use super::*;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::SigningKey;
use openssl::pkey::PKey;
use openssl::x509::X509;
use rand::RngCore;
use tzap_core::format::{FormatError, FORMAT_VERSION, VOLUME_FORMAT_REV_45};
use tzap_core::reader::RecipientWrapRecordContext;
use tzap_core::{
    volume_file, ArchiveRepairPlan, KdfParams, MasterKey, NonSeekableReaderOptions, OpenedArchive, ReaderOptions, SeekableArchiveKey, SeekableVolumeInputs,
    VolumeOpenReport, WriterOptions,
};
use tzap_plugin_keywrap::{
    dispatch_key_wrap_record, wrap_master_key_for_recipient, ArchiveIdentity as KeyWrapArchiveIdentity, KeyWrapOutcome, KeyWrapSuite, PrivateKeyLookup,
    RecipientRecordInput, RecipientRecordMetadata,
};
use tzap_plugin_signing::x509_chain::{self, X509RootAuthSigner};
use zeroize::Zeroizing;

pub(crate) mod create;
pub(crate) mod extract;
pub(crate) mod keygen;
pub(crate) mod list;
pub(crate) mod verify;

pub(crate) use crate::cli::*;
pub(crate) use crate::formatters::*;
pub(crate) use crate::os_input::*;

#[cfg(test)]
pub(crate) use create::*;
#[cfg(test)]
pub(crate) use verify::*;

pub(crate) fn resolve_jobs(jobs: Option<usize>) -> Result<usize> {
    let jobs = jobs.unwrap_or_else(default_jobs);
    if jobs == 0 {
        return Err(UsageError("--jobs must be at least 1").into());
    }
    Ok(jobs)
}

#[derive(Debug)]
pub(crate) struct UsageError(pub(crate) &'static str);

impl std::fmt::Display for UsageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for UsageError {}

#[derive(Debug, Clone)]
pub(crate) struct ArchiveInputSelection {
    pub(crate) paths: Vec<String>,
    pub(crate) autodiscovered: bool,
}

pub(crate) struct OpenedArchiveSelection {
    pub(crate) volumes: Vec<OpenedArchiveVolume>,
    pub(crate) opened: OpenedArchive,
}

pub(crate) struct OpenedArchiveVolume {
    pub(crate) source: ArchiveVolumeFile,
    volume_index: u32,
}

#[derive(Clone)]
pub(crate) struct ArchiveVolumeFile {
    pub(crate) path: String,
    file: Arc<File>,
}

impl OpenedArchiveSelection {
    fn from_inputs(files: &[ArchiveVolumeFile], opened: OpenedArchive, report: VolumeOpenReport) -> Self {
        let volumes = report
            .accepted
            .into_iter()
            .map(|volume| OpenedArchiveVolume { source: files[volume.input_index].clone(), volume_index: volume.volume_index })
            .collect();
        Self { volumes, opened }
    }
}

pub(crate) struct CliRecipientPrivateKeyLookup {
    pub(crate) private_key_bytes: Zeroizing<Vec<u8>>,
    pub(crate) private_key_spki_der: Option<Vec<u8>>,
}

impl std::fmt::Debug for CliRecipientPrivateKeyLookup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CliRecipientPrivateKeyLookup")
            .field("private_key_bytes", &"[REDACTED]")
            .field("private_key_spki_der", &self.private_key_spki_der.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl PrivateKeyLookup for CliRecipientPrivateKeyLookup {
    fn lookup_private_key(
        &self,
        _archive_identity: &KeyWrapArchiveIdentity,
        _metadata: &RecipientRecordMetadata,
        recipient_identity_bytes: &[u8],
    ) -> Option<Vec<u8>> {
        if let Some(private_key_spki_der) = self.private_key_spki_der.as_ref() {
            let certificate = X509::from_der(recipient_identity_bytes).ok()?;
            let certificate_spki_der = certificate.public_key().ok()?.public_key_to_der().ok()?;
            if certificate_spki_der != *private_key_spki_der {
                return None;
            }
        }
        Some(self.private_key_bytes.to_vec())
    }
}

#[derive(Debug, Default)]
pub(crate) struct RecipientWrapOpenStats {
    pub(crate) records_seen: usize,
    pub(crate) no_matching_private_key: usize,
    pub(crate) invalid_record_or_unwrap: usize,
    pub(crate) policy_rejected: usize,
    pub(crate) unsupported_record: usize,
    pub(crate) candidate_count: usize,
}

pub(crate) struct RepairedArchiveOutput {
    pub(crate) path: String,
    pub(crate) volume_index: u32,
    pub(crate) repaired_block_count: usize,
    pub(crate) repaired_metadata_region_count: usize,
    pub(crate) reconstructed: bool,
}

pub(crate) fn resolve_archive_input_paths(primary: &str, additional: &[String], allow_autodiscovery: bool) -> Result<ArchiveInputSelection> {
    let mut paths = Vec::with_capacity(additional.len() + 1);
    paths.push(primary.to_owned());
    paths.extend(additional.iter().cloned());
    if !allow_autodiscovery || !additional.is_empty() || primary == "-" {
        return Ok(ArchiveInputSelection { paths, autodiscovered: false });
    }

    let Some(file_name) = Path::new(primary).file_name().and_then(|name| name.to_str()) else {
        return Ok(ArchiveInputSelection { paths, autodiscovered: false });
    };
    let Some(pattern) = volume_file::parse_volume_file_name(file_name) else {
        return Ok(ArchiveInputSelection { paths, autodiscovered: false });
    };
    let mut discovered = discover_volume_siblings(Path::new(primary), &pattern.base)?;
    let primary_index = discovered
        .iter()
        .enumerate()
        .filter_map(|(index, path)| Some((index, Path::new(path).file_name()?.to_str()?)))
        .filter(|(_, name)| name.eq_ignore_ascii_case(file_name))
        .max_by_key(|(_, name)| *name == file_name)
        .map(|(index, _)| index);
    if let Some(index) = primary_index {
        discovered.remove(index);
    }
    paths.extend(discovered);
    Ok(ArchiveInputSelection { autodiscovered: paths.len() > 1, paths })
}

pub(crate) fn open_volume_inputs_from_paths(paths: &[String]) -> Result<Vec<File>> {
    paths.iter().map(|path| File::open(path).with_context(|| format!("failed to read archive {path}"))).collect()
}

pub(crate) fn write_repaired_archive_copies<F>(
    volumes: &[OpenedArchiveVolume],
    opened: &OpenedArchive,
    repair_plan: &ArchiveRepairPlan<'_>,
    mut verify_candidate_set: F,
) -> Result<Vec<RepairedArchiveOutput>>
where
    F: FnMut(&[String]) -> Result<()>,
{
    if repair_plan.is_empty() {
        return Ok(Vec::new());
    }

    let source_by_volume = volumes.iter().map(|volume| (volume.volume_index, &volume.source)).collect::<BTreeMap<_, _>>();

    let reference_path = volumes.first().ok_or_else(|| anyhow!("repair output has no source volume"))?.source.path.clone();
    let stripe_width = opened.volume_header.stripe_width;
    let mut jobs = Vec::new();
    for &volume_index in repair_plan.volume_indexes() {
        let output_reference = source_by_volume.get(&volume_index).map(|source| source.path.as_str()).unwrap_or(&reference_path);
        let output_path = fixed_archive_volume_output_path(output_reference, stripe_width, volume_index)?;
        if output_path.exists() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("fixed output already exists: {}", output_path.display())).into());
        }
        jobs.push((volume_index, output_path));
    }

    let mut staged: Vec<(u32, tempfile::NamedTempFile, PathBuf, usize, usize, bool)> = Vec::new();
    for (volume_index, output_path) in jobs {
        let parent = output_path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::Builder::new()
            .prefix(".tzap-fixed-")
            .suffix(".partial")
            .tempfile_in(parent)
            .with_context(|| format!("failed to create temporary fixed output in {}", parent.display()))?;
        let report = repair_plan
            .write_repaired_volume(volume_index, temp.as_file_mut())
            .with_context(|| format!("failed to write fixed archive volume {volume_index}"))?;
        temp.as_file_mut().sync_all().with_context(|| format!("failed to sync repaired output {}", output_path.display()))?;
        staged.push((volume_index, temp, output_path, report.repaired_block_record_count, report.repaired_metadata_region_count, report.reconstructed));
    }

    let staged_paths = staged.iter().map(|(index, temp, _, _, _, _)| (*index, temp.path().to_string_lossy().into_owned())).collect::<BTreeMap<_, _>>();
    let mut candidate_paths = Vec::with_capacity(stripe_width as usize);
    for volume_index in 0..stripe_width {
        if let Some(path) = staged_paths.get(&volume_index) {
            candidate_paths.push(path.clone());
        } else if let Some(source) = source_by_volume.get(&volume_index) {
            candidate_paths.push(source.path.clone());
        } else {
            return Err(anyhow!("repair candidate set is missing volume {volume_index}"));
        }
    }
    verify_candidate_set(&candidate_paths).context("fixed archive candidate failed independent verification")?;

    let mut outputs: Vec<RepairedArchiveOutput> = Vec::new();
    for (volume_index, temp, output_path, repaired_block_count, repaired_metadata_region_count, reconstructed) in staged {
        if let Err(error) = temp.persist_noclobber(&output_path) {
            for output in &outputs {
                let _ = fs::remove_file(&output.path);
            }
            return Err(error.error).with_context(|| format!("failed to publish fixed output {}", output_path.display()));
        }
        outputs.push(RepairedArchiveOutput {
            path: output_path.to_string_lossy().into_owned(),
            volume_index,
            repaired_block_count,
            repaired_metadata_region_count,
            reconstructed,
        });
    }

    Ok(outputs)
}

pub(crate) fn fixed_archive_volume_output_path(input: &str, stripe_width: u32, volume_index: u32) -> Result<PathBuf> {
    let path = Path::new(input);
    let file_name = path.file_name().and_then(|file_name| file_name.to_str()).ok_or_else(|| anyhow!("archive path has no UTF-8 file name: {input}"))?;
    let fixed_name = if let Some(pattern) = volume_file::parse_volume_file_name(file_name) {
        volume_file::volume_file_name(&format!("{}.fixed", pattern.base), usize::try_from(volume_index).context("volume index overflow")?)
    } else if stripe_width > 1 {
        let base = volume_file::multi_volume_base_name(file_name);
        volume_file::volume_file_name(&format!("{base}.fixed"), usize::try_from(volume_index).context("volume index overflow")?)
    } else {
        let fixed_name = if let Some(extension) = path.extension().and_then(|extension| extension.to_str()) {
            let stem = path.file_stem().and_then(|stem| stem.to_str()).ok_or_else(|| anyhow!("archive path has no UTF-8 stem: {input}"))?;
            format!("{stem}.fixed.{extension}")
        } else {
            format!("{file_name}.fixed")
        };
        fixed_name
    };
    Ok(path.with_file_name(fixed_name))
}

pub(crate) fn discover_volume_siblings(primary: &Path, base: &str) -> Result<Vec<String>> {
    // A bare relative file name (`archive.vol000.tzap`, no directory
    // component) has `parent() == Some("")`, not `None` -- `unwrap_or_else`
    // only substitutes on `None`, so the empty path used to reach
    // `read_dir` unchanged. `read_dir("")` fails with `NotFound`, which the
    // match below treats as "no siblings" instead of an error, so the most
    // common way to invoke this CLI (from inside the archive's own
    // directory, no `./` prefix) silently discovered zero sibling volumes
    // and every multi-volume archive looked corrupt. Matches the same
    // empty-parent normalization `volume_output_path` already applies on
    // the write side.
    let parent = primary.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let discovered = match volume_file::discover_sibling_volume_paths(parent, base) {
        Ok(paths) => paths,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("failed to inspect archive directory {}", parent.display())),
    };
    Ok(discovered.into_iter().map(|path| path.to_string_lossy().into_owned()).collect())
}

pub(crate) fn reject_multi_volume_bootstrap(volume_count: usize, bootstrap: Option<&str>) -> Result<()> {
    if volume_count > 1 && bootstrap.is_some() {
        return Err(anyhow!(FormatError::ReaderUnsupported("multi-volume inputs with --bootstrap are not supported; pass volume files without --bootstrap",)));
    }
    Ok(())
}

pub(crate) struct ArchiveStdinOpenOptions<'a> {
    pub(crate) paths: &'a [String],
    pub(crate) stdout: bool,
    pub(crate) volumes: &'a [String],
    pub(crate) password_stdin: bool,
    pub(crate) password: bool,
    pub(crate) keyfile: Option<&'a str>,
    pub(crate) recipient_key: Option<&'a str>,
    pub(crate) insecure_zero_key: bool,
}

pub(crate) fn reject_archive_stdin_open_options(options: ArchiveStdinOpenOptions<'_>) -> Result<()> {
    if !options.volumes.is_empty() {
        return Err(anyhow!(FormatError::ReaderUnsupported("archive stdin must be the only archive input",)));
    }
    if options.stdout {
        return Err(anyhow!(FormatError::ReaderUnsupported("--stdout is not supported for archive stdin extraction",)));
    }
    if !options.paths.is_empty() {
        return Err(anyhow!(FormatError::ReaderUnsupported("selected-path extraction is not supported for archive stdin",)));
    }
    reject_archive_stdin_key_options(options.password_stdin, options.password, options.keyfile, options.recipient_key, options.insecure_zero_key)
}

pub(crate) fn reject_archive_stdin_list_options(
    volumes: &[String],
    password_stdin: bool,
    password: bool,
    keyfile: Option<&str>,
    recipient_key: Option<&str>,
    insecure_zero_key: bool,
) -> Result<()> {
    if !volumes.is_empty() {
        return Err(anyhow!(FormatError::ReaderUnsupported("archive stdin must be the only archive input",)));
    }
    reject_archive_stdin_key_options(password_stdin, password, keyfile, recipient_key, insecure_zero_key)
}

pub(crate) fn reject_archive_stdin_key_options(
    password_stdin: bool,
    password: bool,
    _keyfile: Option<&str>,
    _recipient_key: Option<&str>,
    insecure_zero_key: bool,
) -> Result<()> {
    if insecure_zero_key {
        return Err(removed_insecure_zero_key_error().into());
    }
    if password_stdin || password {
        return Err(anyhow!(FormatError::ReaderUnsupported(
            "archive stdin currently supports raw --keyfile, --recipient-key, or no-key unencrypted archives only",
        )));
    }
    Ok(())
}

pub(crate) fn load_archive_stdin_key(keyfile: Option<&str>, password_stdin: bool, password: bool, insecure_zero_key: bool) -> Result<MasterKey> {
    reject_archive_stdin_key_options(password_stdin, password, keyfile, None, insecure_zero_key)?;
    if keyfile.is_some() {
        return load_raw_master_key(keyfile);
    }
    Err(anyhow!(FormatError::KeyMaterialMismatch).context("encrypted archive stdin requires --keyfile; unencrypted archive stdin uses no key source"))
}

pub(crate) fn read_optional_bootstrap_sidecar(path: Option<&str>) -> Result<Option<Vec<u8>>> {
    path.map(|path| fs::read(path).with_context(|| format!("failed to read bootstrap sidecar {path}"))).transpose()
}

pub(crate) fn open_archive_volume_files(
    selection: &ArchiveInputSelection,
    skip_unusable_explicit_inputs: bool,
    mut report_rejected: impl FnMut(&str, &io::Error),
) -> Result<Vec<ArchiveVolumeFile>> {
    let mut files = Vec::with_capacity(selection.paths.len());
    let mut first_error = None;
    for (index, path) in selection.paths.iter().enumerate() {
        let can_skip = if selection.autodiscovered { index != 0 } else { skip_unusable_explicit_inputs };
        match File::open(path) {
            Ok(file) => files.push(ArchiveVolumeFile { path: path.clone(), file: Arc::new(file) }),
            Err(error) if can_skip => {
                report_rejected(path, &error);
                first_error.get_or_insert_with(|| anyhow!(error).context(format!("failed to read archive {path}")));
            }
            Err(error) => return Err(error).with_context(|| format!("failed to read archive {path}")),
        }
    }
    if files.is_empty() {
        return Err(first_error.unwrap_or_else(|| anyhow!("at least one archive volume is required")));
    }
    Ok(files)
}

pub(crate) fn seekable_volume_inputs(files: &[ArchiveVolumeFile], autodiscovered: bool) -> SeekableVolumeInputs<Arc<File>> {
    let readers = files.iter().map(|source| Arc::clone(&source.file)).collect::<Vec<_>>();
    if autodiscovered {
        SeekableVolumeInputs::from_discovery(readers)
    } else {
        readers.into()
    }
}

pub(crate) fn open_archive_selection(
    selection: &ArchiveInputSelection,
    credentials: ArchiveOpenCredentials<'_>,
    bootstrap: Option<&str>,
    options: ReaderOptions,
) -> Result<OpenedArchiveSelection> {
    if matches!(credentials, ArchiveOpenCredentials::Recipient(_)) && bootstrap.is_some() {
        return Err(anyhow!(FormatError::ReaderUnsupported("--recipient-key is not currently supported with --bootstrap",)));
    }
    let files = open_archive_volume_files(selection, false, |_, _| {})?;
    let readers = seekable_volume_inputs(&files, selection.autodiscovered);
    let (opened, report) = match credentials {
        ArchiveOpenCredentials::Key(key) => {
            reject_multi_volume_bootstrap(files.len(), bootstrap)?;
            let sidecar = read_optional_bootstrap_sidecar(bootstrap)?;
            OpenedArchive::open_seekable_inputs(readers, key.as_core_key(), sidecar.as_deref(), options)?
        }
        ArchiveOpenCredentials::Recipient(recipient_key) => {
            let lookup = load_recipient_private_key_lookup(recipient_key)?;
            let mut stats = RecipientWrapOpenStats::default();
            OpenedArchive::open_seekable_inputs_with_recipient_wrap_resolver(
                readers,
                |context| recipient_wrap_candidates_for_record(context, &lookup, &mut stats),
                options,
            )
            .map_err(|err| recipient_wrap_open_error(err, &stats))
            .context("failed to open RecipientWrap archive")?
        }
    };
    Ok(OpenedArchiveSelection::from_inputs(&files, opened, report))
}

pub(crate) fn recipient_wrap_candidates_for_record(
    context: RecipientWrapRecordContext<'_>,
    lookup: &CliRecipientPrivateKeyLookup,
    stats: &mut RecipientWrapOpenStats,
) -> std::result::Result<Vec<[u8; 32]>, FormatError> {
    stats.records_seen += 1;
    let input = RecipientRecordInput {
        archive_identity: KeyWrapArchiveIdentity {
            archive_uuid: context.archive_identity.archive_uuid,
            session_id: context.archive_identity.session_id,
            format_version: context.archive_identity.format_version,
            volume_format_rev: context.archive_identity.volume_format_rev,
        },
        metadata: RecipientRecordMetadata {
            profile_id: context.record.profile_id,
            recipient_identity_type: context.record.recipient_identity_type,
            recipient_identity_digest: context.record.recipient_identity_digest,
        },
        recipient_identity_bytes: context.record.recipient_identity_bytes.clone(),
        profile_payload_bytes: context.record.profile_payload_bytes.clone(),
    };
    match dispatch_key_wrap_record(input, lookup) {
        KeyWrapOutcome::UnwrappedCandidateMasterKey { master_key, .. } => {
            stats.candidate_count += 1;
            Ok(vec![master_key])
        }
        KeyWrapOutcome::NoMatchingPrivateKey => {
            stats.no_matching_private_key += 1;
            Ok(Vec::new())
        }
        KeyWrapOutcome::InvalidRecord => {
            stats.invalid_record_or_unwrap += 1;
            Ok(Vec::new())
        }
        KeyWrapOutcome::CertificatePolicyRejected => {
            stats.policy_rejected += 1;
            Ok(Vec::new())
        }
        KeyWrapOutcome::UnsupportedProfileId
        | KeyWrapOutcome::UnsupportedArchiveIdentity
        | KeyWrapOutcome::UnsupportedRecipientIdentity
        | KeyWrapOutcome::UnsupportedSuite => {
            stats.unsupported_record += 1;
            Ok(Vec::new())
        }
    }
}

pub(crate) fn recipient_wrap_open_error(err: FormatError, stats: &RecipientWrapOpenStats) -> anyhow::Error {
    if !matches!(err, FormatError::KeyMaterialMismatch) {
        return anyhow!(err);
    }
    if stats.candidate_count > 0 {
        return anyhow!(err).context("recipient private key unwrapped a candidate, but archive header_hmac did not verify");
    }
    if stats.records_seen == 0 {
        return anyhow!(err).context("recipient-wrap archive has no recipient records");
    }
    if stats.policy_rejected > 0 && stats.invalid_record_or_unwrap == 0 {
        return anyhow!(err).context("recipient record matched, but was rejected by recipient certificate policy");
    }
    if stats.no_matching_private_key > 0 && stats.invalid_record_or_unwrap == 0 {
        return anyhow!(err).context("no matching recipient private key for archive");
    }
    anyhow!(err).context("recipient private key did not match any recipient record or failed recipient unwrap")
}

pub(crate) fn validate_verify_key_holding_key_source(
    keyfile: Option<&str>,
    recipient_key: Option<&str>,
    password_stdin: bool,
    password: bool,
    insecure_zero_key: bool,
) -> Result<()> {
    if insecure_zero_key {
        return Err(removed_insecure_zero_key_error().into());
    }
    let count = usize::from(keyfile.is_some()) + usize::from(recipient_key.is_some()) + usize::from(password_stdin) + usize::from(password);
    if count > 1 {
        return Err(UsageError("verify accepts at most one key source: --keyfile, --recipient-key, --password, or --password-stdin").into());
    }
    Ok(())
}

pub(crate) fn load_ed25519_signing_key(path: &str) -> Result<SigningKey> {
    let seed = load_32_byte_key_file("Ed25519 signing key seed", path)?;
    Ok(SigningKey::from_bytes(&seed))
}

pub(crate) fn load_create_root_auth_profile(
    signing_key: Option<&str>,
    signing_cert: Option<&str>,
    signing_private_key: Option<&str>,
    signing_chain: &[String],
    x509_signature_scheme: Option<CliX509SignatureScheme>,
) -> Result<Option<CreateRootAuthProfile>> {
    match (signing_key, signing_cert, signing_private_key) {
        (Some(path), None, None) => {
            if x509_signature_scheme.is_some() {
                return Err(UsageError("--x509-signature-scheme requires --signing-cert").into());
            }
            let signing_key = load_ed25519_signing_key(path)?;
            let signer_identity = signing_key.verifying_key().to_bytes();
            Ok(Some(CreateRootAuthProfile::Ed25519 { signing_key, signer_identity }))
        }
        (None, Some(cert_path), Some(private_key_path)) => {
            let cert = fs::read(cert_path).with_context(|| format!("failed to read signing certificate {cert_path}"))?;
            let private_key = fs::read(private_key_path).with_context(|| format!("failed to read signing private key {private_key_path}"))?;
            let chain_der = load_x509_certificate_files(signing_chain)?;
            let signed_at = current_unix_seconds()?;
            let signer = if let Some(scheme) = x509_signature_scheme {
                X509RootAuthSigner::from_pem_or_der_with_signature_scheme(&cert, &private_key, chain_der, signed_at, scheme.to_plugin_scheme())
            } else {
                X509RootAuthSigner::from_pem_or_der(&cert, &private_key, chain_der, signed_at)
            }
            .with_context(|| format!("failed to load X.509 signing profile from {cert_path}"))?;
            Ok(Some(CreateRootAuthProfile::X509(signer)))
        }
        (None, None, None) => {
            if !signing_chain.is_empty() {
                return Err(UsageError("--signing-chain requires --signing-cert").into());
            }
            if x509_signature_scheme.is_some() {
                return Err(UsageError("--x509-signature-scheme requires --signing-cert").into());
            }
            Ok(None)
        }
        _ => Err(UsageError("create requires either --signing-key or --signing-cert with --signing-private-key").into()),
    }
}

pub(crate) fn load_ed25519_public_key(path: &str) -> Result<[u8; 32]> {
    load_32_byte_key_file("Ed25519 public key", path)
}

pub(crate) fn load_x509_certificate_files(paths: &[String]) -> Result<Vec<Vec<u8>>> {
    let mut certificates = Vec::new();
    for path in paths {
        let bytes = fs::read(path).with_context(|| format!("failed to read certificate {path}"))?;
        certificates.extend(x509_chain::certificates_der_from_pem_or_der(&bytes).with_context(|| format!("failed to parse certificate {path}"))?);
    }
    Ok(certificates)
}

pub(crate) fn load_x509_trusted_roots(paths: &[String], include_official_tzap_root: bool) -> Result<Vec<Vec<u8>>> {
    let mut certificates = Vec::new();
    if include_official_tzap_root {
        certificates.push(
            x509_chain::certificate_der_from_pem_or_der(OFFICIAL_TZAP_ROOT_CERT_PEM)
                .with_context(|| format!("failed to parse embedded TZAP root certificate {OFFICIAL_TZAP_ROOT_CERT_SHA256}"))?,
        );
    }
    certificates.extend(load_x509_certificate_files(paths)?);
    Ok(certificates)
}

pub(crate) fn load_single_x509_certificate_file(label: &'static str, path: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {label} {path}"))?;
    let certificates = x509_chain::certificates_der_from_pem_or_der(&bytes).with_context(|| format!("failed to parse {label} {path}"))?;
    match certificates.as_slice() {
        [certificate] => Ok(certificate.clone()),
        [] => bail!("{label} must contain exactly one X.509 certificate"),
        _ => bail!("{label} must contain exactly one X.509 certificate"),
    }
}

pub(crate) fn load_recipient_private_key_lookup(path: &str) -> Result<CliRecipientPrivateKeyLookup> {
    let bytes = Zeroizing::new(fs::read(path).with_context(|| format!("failed to read recipient key {path}"))?);
    if bytes.len() == 32 {
        return Ok(CliRecipientPrivateKeyLookup { private_key_bytes: bytes, private_key_spki_der: None });
    }
    let private_key = if bytes.starts_with(b"-----BEGIN") {
        PKey::private_key_from_pem(&bytes).with_context(|| format!("failed to parse recipient private key {path}"))?
    } else {
        PKey::private_key_from_der(&bytes).with_context(|| format!("failed to parse recipient private key {path}"))?
    };
    let private_key_bytes = Zeroizing::new(private_key.private_key_to_der().with_context(|| format!("failed to normalize recipient private key {path}"))?);
    let private_key_spki_der = private_key.public_key_to_der().ok();
    Ok(CliRecipientPrivateKeyLookup { private_key_bytes, private_key_spki_der })
}

pub(crate) fn generate_random_master_key() -> Result<MasterKey> {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    MasterKey::from_raw_key(&bytes).map_err(Into::into)
}

pub(crate) fn build_recipient_wrap_record(
    recipient_cert_path: &str,
    master_key: &MasterKey,
    options: &mut WriterOptions,
) -> Result<tzap_core::wire::RecipientRecordV1> {
    let recipient_certificate = load_single_x509_certificate_file("recipient certificate", recipient_cert_path)?;
    let archive_identity = recipient_wrap_archive_identity_for_writer(options);
    let master_key_bytes = master_key.0;
    for suite in [KeyWrapSuite::X25519HkdfSha256ChaCha20Poly1305, KeyWrapSuite::P256HkdfSha256Aes256Gcm] {
        match wrap_master_key_for_recipient(archive_identity.clone(), &recipient_certificate, &master_key_bytes, suite) {
            Ok(record) => return Ok(record),
            Err(KeyWrapOutcome::InvalidRecord) | Err(KeyWrapOutcome::UnsupportedSuite) => {}
            Err(outcome) => return Err(key_wrap_outcome_error(outcome)),
        }
    }
    Err(anyhow!(FormatError::WriterUnsupported("recipient certificate is not supported by keywrap-v1 suites",)))
}

pub(crate) fn recipient_wrap_archive_identity_for_writer(options: &mut WriterOptions) -> KeyWrapArchiveIdentity {
    let archive_uuid = *options.archive_uuid.get_or_insert_with(random_16_bytes);
    let session_id = *options.session_id.get_or_insert_with(random_16_bytes);
    KeyWrapArchiveIdentity { archive_uuid, session_id, format_version: FORMAT_VERSION, volume_format_rev: VOLUME_FORMAT_REV_45 }
}

pub(crate) fn random_16_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

pub(crate) fn key_wrap_outcome_error(outcome: KeyWrapOutcome) -> anyhow::Error {
    match outcome {
        KeyWrapOutcome::UnsupportedProfileId => anyhow!(FormatError::ReaderUnsupported("unsupported keywrap recipient profile",)),
        KeyWrapOutcome::UnsupportedArchiveIdentity => anyhow!(FormatError::ReaderUnsupported("unsupported keywrap archive identity",)),
        KeyWrapOutcome::UnsupportedRecipientIdentity => anyhow!(FormatError::ReaderUnsupported("unsupported keywrap recipient identity",)),
        KeyWrapOutcome::UnsupportedSuite => anyhow!(FormatError::ReaderUnsupported("unsupported keywrap recipient suite",)),
        KeyWrapOutcome::CertificatePolicyRejected => anyhow!(FormatError::ReaderUnsupported("recipient certificate policy rejected",)),
        KeyWrapOutcome::InvalidRecord => anyhow!(FormatError::InvalidArchive("invalid keywrap recipient record",)),
        KeyWrapOutcome::NoMatchingPrivateKey => anyhow!(FormatError::KeyMaterialMismatch).context("no matching recipient private key for archive"),
        KeyWrapOutcome::UnwrappedCandidateMasterKey { .. } => anyhow!(FormatError::WriterInvariant("keywrap success outcome cannot be converted to error",)),
    }
}

pub(crate) fn current_unix_seconds() -> Result<i64> {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).context("system clock is before the Unix epoch")?.as_secs();
    i64::try_from(seconds).context("current Unix timestamp exceeds i64")
}

pub(crate) fn load_32_byte_key_file(label: &'static str, path: &str) -> Result<[u8; 32]> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {label} {path}"))?;
    if bytes.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }

    let hex = std::str::from_utf8(&bytes).with_context(|| format!("{label} must contain either 32 raw bytes or 64 hex characters"))?.trim();
    if hex.len() != 64 {
        bail!("{label} must contain either 32 raw bytes or 64 hex characters");
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[idx] = decode_hex_byte(chunk)?;
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_create_key(
    keyfile: Option<&str>,
    password_stdin: bool,
    password: bool,
    no_encryption: bool,
    insecure_zero_key: bool,
    t_cost: u32,
    m_cost_kib: u32,
    parallelism: u32,
) -> Result<CreateKey> {
    if password_stdin {
        let passphrase = read_passphrase_stdin()?;
        validate_argon2_params(t_cost, m_cost_kib, parallelism)?;
        let mut salt = vec![0u8; DEFAULT_ARGON2_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let kdf_params = KdfParams::Argon2id { t_cost, m_cost_kib, parallelism, salt };
        let master_key = MasterKey::derive_from_passphrase(&kdf_params, &passphrase)?;
        return Ok(CreateKey { master_key, kdf_params });
    }
    if password {
        let passphrase = read_passphrase_interactive_create()?;
        validate_argon2_params(t_cost, m_cost_kib, parallelism)?;
        let mut salt = vec![0u8; DEFAULT_ARGON2_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let kdf_params = KdfParams::Argon2id { t_cost, m_cost_kib, parallelism, salt };
        let master_key = MasterKey::derive_from_passphrase(&kdf_params, &passphrase)?;
        return Ok(CreateKey { master_key, kdf_params });
    }
    if no_encryption {
        return Ok(CreateKey { master_key: insecure_zero_master_key()?, kdf_params: KdfParams::None });
    }
    if insecure_zero_key {
        return Err(removed_insecure_zero_key_error().into());
    }
    Ok(CreateKey { master_key: load_raw_master_key(keyfile)?, kdf_params: KdfParams::Raw })
}

pub(crate) enum ArchiveOpenKey {
    MasterKey(MasterKey),
    Passphrase(Zeroizing<String>),
    Unencrypted,
}

impl Clone for ArchiveOpenKey {
    fn clone(&self) -> Self {
        match self {
            Self::MasterKey(key) => Self::MasterKey(key.clone()),
            Self::Passphrase(passphrase) => Self::Passphrase(Zeroizing::new(passphrase.to_string())),
            Self::Unencrypted => Self::Unencrypted,
        }
    }
}

impl ArchiveOpenKey {
    pub(crate) fn as_core_key(&self) -> SeekableArchiveKey<'_> {
        match self {
            Self::MasterKey(key) => SeekableArchiveKey::MasterKey(key),
            Self::Passphrase(passphrase) => SeekableArchiveKey::Passphrase(passphrase),
            Self::Unencrypted => SeekableArchiveKey::Unencrypted,
        }
    }
}

pub(crate) enum ArchiveOpenCredentials<'a> {
    Key(ArchiveOpenKey),
    Recipient(&'a str),
}

impl Clone for ArchiveOpenCredentials<'_> {
    fn clone(&self) -> Self {
        match self {
            Self::Key(key) => Self::Key(key.clone()),
            Self::Recipient(path) => Self::Recipient(path),
        }
    }
}

pub(crate) fn load_archive_open_credentials<'a>(
    keyfile: Option<&str>,
    recipient_key: Option<&'a str>,
    password_stdin: bool,
    password: bool,
    insecure_zero_key: bool,
) -> Result<ArchiveOpenCredentials<'a>> {
    if let Some(path) = recipient_key {
        return Ok(ArchiveOpenCredentials::Recipient(path));
    }
    load_archive_open_key(keyfile, password_stdin, password, insecure_zero_key).map(ArchiveOpenCredentials::Key)
}

fn load_archive_open_key(keyfile: Option<&str>, password_stdin: bool, password: bool, insecure_zero_key: bool) -> Result<ArchiveOpenKey> {
    if password_stdin {
        return read_passphrase_stdin().map(ArchiveOpenKey::Passphrase);
    }
    if password {
        return read_passphrase_interactive_open().map(ArchiveOpenKey::Passphrase);
    }
    if insecure_zero_key {
        return Err(removed_insecure_zero_key_error().into());
    }
    if keyfile.is_some() {
        return load_raw_master_key(keyfile).map(ArchiveOpenKey::MasterKey);
    }
    Ok(ArchiveOpenKey::Unencrypted)
}

pub(crate) fn insecure_zero_master_key() -> Result<MasterKey> {
    MasterKey::from_raw_key(&INSECURE_ZERO_KEY).map_err(Into::into)
}

pub(crate) fn validate_argon2_params(t_cost: u32, m_cost_kib: u32, parallelism: u32) -> Result<()> {
    tzap_core::validate_argon2id_params(t_cost, m_cost_kib, parallelism).map_err(Into::into)
}

pub(crate) fn load_raw_master_key(keyfile: Option<&str>) -> Result<MasterKey> {
    let keyfile = keyfile.ok_or_else(|| {
        anyhow!("no key source provided; use --password-stdin, --password, --keyfile PATH, --recipient-cert FILE, or --no-encryption for create")
    })?;
    let bytes = Zeroizing::new(fs::read(keyfile).with_context(|| format!("failed to read keyfile {keyfile}"))?);
    if bytes.len() == 32 {
        return MasterKey::from_raw_key(&bytes).map_err(Into::into);
    }

    let hex = std::str::from_utf8(&bytes).context("keyfile must contain either 32 raw bytes or 64 hex characters")?.trim();
    if hex.len() != 64 {
        bail!("keyfile must contain either 32 raw bytes or 64 hex characters");
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        raw[idx] = decode_hex_byte(chunk)?;
    }
    MasterKey::from_raw_key(&raw[..]).map_err(Into::into)
}

pub(crate) fn read_passphrase_stdin() -> Result<Zeroizing<String>> {
    let mut passphrase = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut passphrase).context("failed to read passphrase from stdin")?;
    if passphrase.ends_with('\n') {
        passphrase.pop();
        if passphrase.ends_with('\r') {
            passphrase.pop();
        }
    }
    if passphrase.is_empty() {
        bail!("passphrase must not be empty");
    }
    Ok(passphrase)
}

pub(crate) fn read_passphrase_interactive_create() -> Result<Zeroizing<String>> {
    loop {
        let first = read_passphrase_interactive("Passphrase: ")?;
        let second = read_passphrase_interactive("Confirm passphrase: ")?;
        if first == second {
            return Ok(first);
        }
        eprintln!("Passphrases do not match; try again.");
    }
}

pub(crate) fn read_passphrase_interactive_open() -> Result<Zeroizing<String>> {
    read_passphrase_interactive("Passphrase: ")
}

pub(crate) fn read_passphrase_interactive(prompt: &str) -> Result<Zeroizing<String>> {
    if !io::stdin().is_terminal() {
        eprint!("{prompt}");
        io::stderr().flush()?;
        return read_non_empty_passphrase(read_passphrase_stdin_fallback()?);
    }

    let passphrase = match read_passphrase_hidden(prompt) {
        Ok(passphrase) => passphrase,
        Err(err) => {
            let _ = err;
            eprint!("{prompt}");
            io::stderr().flush()?;
            read_passphrase_stdin_fallback()?
        }
    };
    read_non_empty_passphrase(passphrase)
}

pub(crate) fn read_non_empty_passphrase(passphrase: Zeroizing<String>) -> Result<Zeroizing<String>> {
    if passphrase.is_empty() {
        bail!("passphrase must not be empty");
    }
    Ok(passphrase)
}

pub(crate) fn read_passphrase_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

pub(crate) fn read_passphrase_stdin_fallback() -> Result<Zeroizing<String>> {
    let mut passphrase = Zeroizing::new(String::new());
    io::stdin().read_line(&mut passphrase).context("failed to read passphrase from stdin")?;
    if passphrase.ends_with('\n') {
        passphrase.pop();
        if passphrase.ends_with('\r') {
            passphrase.pop();
        }
    }
    Ok(passphrase)
}

pub(crate) fn decode_hex_byte(bytes: &[u8]) -> Result<u8> {
    Ok((decode_hex_nibble(bytes[0])? << 4) | decode_hex_nibble(bytes[1])?)
}

pub(crate) fn decode_hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("keyfile contains non-hex characters"),
    }
}

pub(crate) fn default_jobs() -> usize {
    std::thread::available_parallelism().map(|jobs| jobs.get()).unwrap_or(1)
}
pub(crate) struct CreateKey {
    pub(crate) master_key: MasterKey,
    pub(crate) kdf_params: KdfParams,
}
#[derive(Debug)]
pub(crate) enum CreateRootAuthProfile {
    Ed25519 { signing_key: SigningKey, signer_identity: [u8; 32] },
    X509(X509RootAuthSigner),
}
pub(crate) fn ensure_distinct_output_paths(left_label: &str, left: &Path, right_label: &str, right: &Path) -> Result<()> {
    let left_identity = output_identity_path(left)?;
    let right_identity = output_identity_path(right)?;
    if paths_may_alias_on_host(&left_identity, &right_identity)? {
        bail!("{left_label} and {right_label} must be different paths: {}", left.display());
    }
    Ok(())
}

fn paths_may_alias_on_host(left: &Path, right: &Path) -> Result<bool> {
    if left == right {
        return Ok(true);
    }
    if left.parent() != right.parent() {
        return Ok(false);
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        let parent = left.parent().unwrap_or_else(|| Path::new("."));
        if !filesystem_is_case_insensitive(parent)? {
            return Ok(false);
        }
        let left_name = left.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
        let right_name = right.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
        Ok(left_name == right_name)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(false)
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn filesystem_is_case_insensitive(parent: &Path) -> Result<bool> {
    let probe = tempfile::tempdir_in(parent).with_context(|| format!("failed to inspect filesystem case sensitivity in {}", parent.display()))?;
    let lowercase = probe.path().join("tzapCaseProbe");
    fs::File::create(&lowercase).with_context(|| format!("failed to inspect filesystem case sensitivity in {}", parent.display()))?;
    Ok(probe.path().join("TZAPCASEPROBE").exists())
}
pub(crate) fn output_identity_path(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().ok_or_else(|| anyhow!("output path must include a file name: {}", path.display()))?;
    let parent = parent.canonicalize().with_context(|| format!("failed to inspect output directory {}", parent.display()))?;
    Ok(parent.join(file_name))
}
pub(crate) fn check_output_path_free(label: &str, path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if path.exists() {
        bail!("{label} already exists: {}; use --force to overwrite", path.display());
    }
    Ok(())
}
pub(crate) fn removed_insecure_zero_key_error() -> UsageError {
    UsageError("--insecure-zero-key was removed in v43; use --no-encryption for plaintext archives")
}
pub(crate) fn reader_options(jobs: usize) -> ReaderOptions {
    ReaderOptions { jobs, ..ReaderOptions::default() }
}
pub(crate) fn non_seekable_reader_options(reader: ReaderOptions) -> NonSeekableReaderOptions {
    NonSeekableReaderOptions { reader, ..NonSeekableReaderOptions::default() }
}
pub(crate) fn archive_path_to_string(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        let std::path::Component::Normal(part) = component else {
            bail!("unsafe archive path component in {}", path.display());
        };
        parts.push(part.to_str().ok_or_else(|| anyhow!("archive path is not valid UTF-8"))?.to_owned());
    }
    if parts.is_empty() {
        bail!("empty archive path");
    }
    Ok(parts.join("/"))
}
pub(crate) struct AtomicOutput<'a> {
    pub(crate) label: &'a str,
    pub(crate) path: &'a Path,
    pub(crate) bytes: &'a [u8],
}
pub(crate) fn write_atomic_output_file(label: &str, path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    write_atomic_output_files(&[AtomicOutput { label, path, bytes }], force)
}
pub(crate) fn write_atomic_output_files(outputs: &[AtomicOutput<'_>], force: bool) -> Result<()> {
    for (index, output) in outputs.iter().enumerate() {
        for previous in &outputs[..index] {
            ensure_distinct_output_paths(previous.label, previous.path, output.label, output.path)?;
        }
        if !force && output.path.exists() {
            bail!("{} already exists: {}; use --force to overwrite", output.label, output.path.display());
        }
    }

    let mut temps = Vec::with_capacity(outputs.len());
    for output in outputs {
        let parent = output.path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::Builder::new()
            .prefix(".tzap-write-")
            .suffix(".partial")
            .tempfile_in(parent)
            .with_context(|| format!("failed to create temporary {} in {}", output.label, parent.display()))?;
        temp.as_file_mut().write_all(output.bytes).with_context(|| format!("failed to write temporary {} {}", output.label, output.path.display()))?;
        temp.as_file_mut().flush().with_context(|| format!("failed to flush temporary {} {}", output.label, output.path.display()))?;
        temp.as_file_mut().sync_all().with_context(|| format!("failed to sync temporary {} {}", output.label, output.path.display()))?;
        temps.push(Some(temp));
    }

    publish_temp_files_transactionally(
        temps.into_iter().map(|temp| temp.ok_or_else(|| anyhow!("missing temporary output"))).collect::<Result<Vec<_>>>()?,
        &outputs.iter().map(|output| output.path.to_path_buf()).collect::<Vec<_>>(),
        force,
    )
}

pub(crate) fn publish_temp_files_transactionally(temps: Vec<tempfile::NamedTempFile>, output_paths: &[PathBuf], force: bool) -> Result<()> {
    if temps.len() != output_paths.len() {
        bail!("temporary and destination output counts differ");
    }
    for (index, output_path) in output_paths.iter().enumerate() {
        for previous in &output_paths[..index] {
            ensure_distinct_output_paths("output", previous, "output", output_path)?;
        }
    }
    let mut backups = Vec::<(PathBuf, PathBuf)>::new();
    if force {
        for output_path in output_paths {
            match fs::symlink_metadata(output_path) {
                Ok(metadata) if metadata.file_type().is_file() || metadata.file_type().is_symlink() => {
                    let parent = output_path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
                    let backup = match tempfile::Builder::new().prefix(".tzap-backup-").tempfile_in(parent) {
                        Ok(backup) => backup,
                        Err(error) => {
                            restore_output_backups(&backups)?;
                            return Err(error).with_context(|| format!("failed to allocate backup for {}", output_path.display()));
                        }
                    };
                    let backup_path = match backup.into_temp_path().keep() {
                        Ok(path) => path,
                        Err(error) => {
                            restore_output_backups(&backups)?;
                            return Err(error.into());
                        }
                    };
                    if let Err(error) = fs::remove_file(&backup_path) {
                        let _ = fs::remove_file(&backup_path);
                        restore_output_backups(&backups)?;
                        return Err(error).with_context(|| format!("failed to prepare backup path for {}", output_path.display()));
                    }
                    if let Err(error) = fs::rename(output_path, &backup_path) {
                        restore_output_backups(&backups)?;
                        return Err(error).with_context(|| format!("failed to preserve existing output {}", output_path.display()));
                    }
                    backups.push((output_path.clone(), backup_path));
                }
                Ok(_) => {
                    restore_output_backups(&backups)?;
                    bail!("output path is not a file: {}", output_path.display());
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    restore_output_backups(&backups)?;
                    return Err(error).with_context(|| format!("failed to inspect output {}", output_path.display()));
                }
            }
        }
    }
    let mut published = Vec::new();
    for (temp, output_path) in temps.into_iter().zip(output_paths) {
        let result = temp.persist_noclobber(output_path);
        match result {
            Ok(_) => published.push(output_path.clone()),
            Err(error) => {
                let mut rollback_error = None;
                for path in &published {
                    if let Err(remove_error) = fs::remove_file(path) {
                        rollback_error.get_or_insert_with(|| anyhow!("failed to remove newly published output {}: {remove_error}", path.display()));
                    }
                }
                if let Err(restore_error) = restore_output_backups(&backups) {
                    rollback_error.get_or_insert(restore_error);
                }
                if let Some(rollback_error) = rollback_error {
                    return Err(error.error).context(format!("publication failed and rollback was incomplete: {rollback_error:#}"));
                }
                return Err(error.error).with_context(|| format!("failed to publish output {}", output_path.display()));
            }
        }
    }
    for (_, saved) in backups {
        fs::remove_file(&saved).with_context(|| format!("outputs were published but backup cleanup failed for {}", saved.display()))?;
    }
    Ok(())
}

fn restore_output_backups(backups: &[(PathBuf, PathBuf)]) -> Result<()> {
    for (original, saved) in backups.iter().rev() {
        fs::rename(saved, original).with_context(|| format!("failed to restore previous output {} from {}", original.display(), saved.display()))?;
    }
    Ok(())
}
