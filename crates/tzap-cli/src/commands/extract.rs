use super::*;

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use tzap_core::format::{FormatError, OperationOutcome};
use tzap_core::reader::ArchiveIndexEntry;
use tzap_core::recovery::{classify_recovery_error, open_salvage_volume_files, RecoveryErrorKind};
use tzap_core::{
    extract_non_seekable_stream_to_dir, extract_non_seekable_stream_to_dir_with_bootstrap_sidecar,
    extract_non_seekable_stream_to_dir_with_recipient_wrap_resolver, extract_non_seekable_stream_to_dir_with_recipient_wrap_resolver_and_bootstrap_sidecar,
    extract_unencrypted_non_seekable_stream_to_dir, extract_unencrypted_non_seekable_stream_to_dir_with_bootstrap_sidecar, ExtractError, ExtractedFilesReport,
    OpenedArchive, SafeExtractionOptions, SalvageArchive, SeekableOpenStage, VolumeOpenReport,
};

pub(crate) fn run_extract(quiet: bool, args: ExtractArgs) -> Result<()> {
    let options = args.extraction_options();
    if args.salvage {
        return run_salvage(quiet, args, options);
    }
    let ExtractArgs {
        archive,
        paths,
        directory,
        stdout,
        dry_run,
        password_stdin,
        password,
        keyfile,
        recipient_key,
        insecure_zero_key,
        bootstrap,
        volumes,
        jobs,
        ..
    } = args;

    let reader_options = reader_options(resolve_jobs(jobs)?);
    reject_multi_volume_bootstrap(1 + volumes.len(), bootstrap.as_deref())?;
    reject_stdout_extract_shape(stdout, paths.len())?;
    if archive == "-" {
        reject_archive_stdin_open_options(ArchiveStdinOpenOptions {
            paths: &paths,
            stdout,
            volumes: &volumes,
            password_stdin,
            password,
            keyfile: keyfile.as_deref(),
            recipient_key: recipient_key.as_deref(),
            insecure_zero_key,
        })?;
        if dry_run {
            eprintln!("extract dry-run summary:");
            eprintln!("  input: archive stdin");
            eprintln!("  destination: {directory}");
            eprintln!("  mode: staged non-seekable extract-all");
            return Ok(());
        }
        let bootstrap_bytes = read_optional_bootstrap_sidecar(bootstrap.as_deref())?;
        let stdin = io::stdin();
        let report = if let Some(keyfile) = keyfile.as_deref() {
            let master_key = load_archive_stdin_key(Some(keyfile), password_stdin, password, insecure_zero_key)?;
            if let Some(bootstrap_bytes) = bootstrap_bytes.as_deref() {
                extract_non_seekable_stream_to_dir_with_bootstrap_sidecar(
                    stdin.lock(),
                    bootstrap_bytes,
                    &master_key,
                    Path::new(&directory),
                    non_seekable_reader_options(reader_options),
                    options,
                )
            } else {
                extract_non_seekable_stream_to_dir(stdin.lock(), &master_key, Path::new(&directory), non_seekable_reader_options(reader_options), options)
            }
        } else if let Some(recipient_key) = recipient_key.as_deref() {
            let lookup = load_recipient_private_key_lookup(recipient_key)?;
            let mut stats = RecipientWrapOpenStats::default();
            if let Some(bootstrap_bytes) = bootstrap_bytes.as_deref() {
                extract_non_seekable_stream_to_dir_with_recipient_wrap_resolver_and_bootstrap_sidecar(
                    stdin.lock(),
                    bootstrap_bytes,
                    |context| recipient_wrap_candidates_for_record(context, &lookup, &mut stats),
                    Path::new(&directory),
                    non_seekable_reader_options(reader_options),
                    options,
                )
            } else {
                extract_non_seekable_stream_to_dir_with_recipient_wrap_resolver(
                    stdin.lock(),
                    |context| recipient_wrap_candidates_for_record(context, &lookup, &mut stats),
                    Path::new(&directory),
                    non_seekable_reader_options(reader_options),
                    options,
                )
            }
        } else if let Some(bootstrap_bytes) = bootstrap_bytes.as_deref() {
            extract_unencrypted_non_seekable_stream_to_dir_with_bootstrap_sidecar(
                stdin.lock(),
                bootstrap_bytes,
                Path::new(&directory),
                non_seekable_reader_options(reader_options),
                options,
            )
        } else {
            extract_unencrypted_non_seekable_stream_to_dir(stdin.lock(), Path::new(&directory), non_seekable_reader_options(reader_options), options)
        }
        .context("failed to extract non-seekable archive stream")?;
        emit_success_summary(
            quiet,
            &format!(
                "extracted {} member(s), {} degraded metadata items to {} using staged non-seekable stream extraction",
                report.extracted_member_count, report.degraded_metadata_count, directory
            ),
        )?;
        return Ok(());
    }
    let selection = resolve_archive_input_paths(&archive, &volumes, bootstrap.is_none())?;
    let credentials = load_archive_open_credentials(keyfile.as_deref(), recipient_key.as_deref(), password_stdin, password, insecure_zero_key)?;
    let opened = open_archive_selection(&selection, credentials, bootstrap.as_deref(), reader_options)
        .with_context(|| format!("failed to open archive {archive}"))?
        .opened;
    let requested_entries = if stdout || dry_run {
        let (entries, missing_paths) = resolve_extract_index_entries(&opened, &paths)?;
        reject_missing_extract_paths(&missing_paths)?;
        entries
    } else {
        Vec::new()
    };
    if stdout {
        let path = requested_entries[0].path.as_str();
        let mut stdout = io::stdout().lock();
        let diagnostics = match opened.extract_file_to_writer(path, &mut stdout) {
            Ok(Some(diagnostics)) => diagnostics,
            Ok(None) => bail!("path not found in archive: {path}"),
            Err(ExtractError::Format(FormatError::ReaderUnsupported(message))) if message.contains("regular file") => {
                bail!("--stdout supports regular file members only");
            }
            Err(err) => return Err(err.into()),
        };
        stdout.flush()?;
        emit_member_metadata_diagnostics(quiet, path, &diagnostics)?;
        return Ok(());
    }

    if dry_run {
        eprintln!("extract dry-run summary:");
        eprintln!("  destination: {directory}");
        eprintln!("  archive members:");
        for entry in &requested_entries {
            eprintln!("    {} ({} bytes)", entry.path, entry.file_data_size);
        }
        return Ok(());
    }

    let selected = if paths.is_empty() { None } else { Some(opened.prepare_selected_file_extraction(&paths)?) };
    if let Some(selected) = &selected {
        reject_missing_extract_paths(selected.missing_paths())?;
    }
    let root = Path::new(&directory);
    fs::create_dir_all(root).with_context(|| format!("failed to create extraction directory {}", root.display()))?;
    let report = match selected {
        Some(selected) => selected.extract_to(root, options, reader_options.jobs)?,
        None => opened.extract_indexed_files_report_to(root, options, reader_options.jobs)?,
    };
    emit_extraction_report(quiet, &directory, report)
}

fn run_salvage(quiet: bool, args: ExtractArgs, options: SafeExtractionOptions) -> Result<()> {
    let ExtractArgs { archive, paths, directory, password_stdin, password, keyfile, recipient_key, insecure_zero_key, volumes, jobs, .. } = args;
    if archive == "-" {
        return Err(UsageError("--salvage requires seekable archive files").into());
    }
    let reader_options = reader_options(resolve_jobs(jobs)?);
    let selection = resolve_archive_input_paths(&archive, &volumes, true)?;
    let files = open_salvage_volume_files(&selection.paths, selection.autodiscovered, |path, error| {
        eprintln!("warning: salvage skipped volume {}: {error}", path.display());
    })?
    .into_iter()
    .map(|(path, file)| ArchiveVolumeFile { path: path.clone(), file: Arc::new(file) })
    .collect::<Vec<_>>();
    let readers = seekable_volume_inputs(&files, selection.autodiscovered);
    let mut stats = RecipientWrapOpenStats::default();
    let credentials = load_archive_open_credentials(keyfile.as_deref(), recipient_key.as_deref(), password_stdin, password, insecure_zero_key)?;
    let opened = match credentials {
        ArchiveOpenCredentials::Key(key) => SalvageArchive::open_with_key(readers, key.as_core_key(), reader_options),
        ArchiveOpenCredentials::Recipient(recipient_key) => {
            let lookup = load_recipient_private_key_lookup(recipient_key)?;
            SalvageArchive::open_with_recipient_wrap_resolver(
                readers,
                |context| recipient_wrap_candidates_for_record(context, &lookup, &mut stats),
                reader_options,
            )
        }
    }
    .map_err(|error| {
        emit_salvage_volume_report(&files, &error.volumes);
        if recipient_key.is_some() && error.cause.stage == SeekableOpenStage::VolumeSet {
            recipient_wrap_open_error(error.cause.cause, &stats)
        } else if classify_recovery_error(&error.cause) == RecoveryErrorKind::HeaderAuthentication {
            anyhow::Error::from(error.cause).context("check the archive key; a volume header may also be damaged")
        } else {
            error.cause.into()
        }
    })
    .with_context(|| format!("failed to open archive {archive} for salvage"))?;
    emit_salvage_volume_report(&files, opened.volume_report());
    let report = opened.extract_to(Path::new(&directory), &paths, options)?;
    let nothing_recovered = report.extraction.operation_outcome == OperationOutcome::Failed;
    let failure = report.extraction.first_entry_error();
    emit_extraction_report(quiet, &directory, report.extraction)?;
    if nothing_recovered {
        return Err(failure.unwrap_or(FormatError::ReaderUnsupported("requested entries were excluded by the restore policy")))
            .context("salvage recovered no requested entries");
    }
    Ok(())
}

fn emit_salvage_volume_report(files: &[ArchiveVolumeFile], volumes: &VolumeOpenReport) {
    for rejected in &volumes.rejected {
        eprintln!("warning: salvage skipped volume {}: {}", files[rejected.input_index].path, rejected.cause);
    }
    if !volumes.missing_volume_indexes.is_empty() {
        eprintln!("warning: salvage missing volume indexes {:?} (configured loss tolerance {})", volumes.missing_volume_indexes, volumes.volume_loss_tolerance);
    }
}

fn emit_extraction_report(quiet: bool, directory: &str, report: ExtractedFilesReport) -> Result<()> {
    let mut extracted_count = 0u64;
    let mut degraded_metadata_count = 0u64;
    for (path, diagnostics) in report.restored {
        extracted_count = extracted_count.checked_add(1).ok_or_else(|| anyhow!("extracted path count overflow"))?;
        degraded_metadata_count = degraded_metadata_count.checked_add(diagnostics.len() as u64).ok_or_else(|| anyhow!("degraded metadata count overflow"))?;
        emit_member_metadata_diagnostics(quiet, &path, &diagnostics)?;
    }
    for outcome in &report.entry_outcomes {
        use tzap_core::format::ArchiveEntryDisposition;
        match (outcome.disposition, outcome.format_error) {
            (ArchiveEntryDisposition::Skipped | ArchiveEntryDisposition::FailedEntry, _) => {
                eprintln!("warning: skipped {} during {}: {}", outcome.archive_path, outcome.stage, outcome.cause);
            }
            (ArchiveEntryDisposition::RestoredWithDegradation, Some(_)) => {
                eprintln!("warning: restored {} with degradation during {}: {}", outcome.archive_path, outcome.stage, outcome.cause);
            }
            _ => {}
        }
    }
    if report.operation_outcome == OperationOutcome::Partial {
        mark_archive_incomplete();
    }
    emit_success_summary(quiet, &format!("extracted {extracted_count} file(s), {degraded_metadata_count} degraded metadata items to {directory}"))?;
    Ok(())
}

pub(crate) struct ExtractArgs {
    pub(crate) archive: String,
    pub(crate) paths: Vec<String>,
    pub(crate) directory: String,
    pub(crate) stdout: bool,
    pub(crate) dry_run: bool,
    pub(crate) salvage: bool,
    pub(crate) overwrite: bool,
    pub(crate) restore: CliRestorePolicy,
    pub(crate) allow_degraded: bool,
    pub(crate) allow_absolute_symlinks: bool,
    pub(crate) fsync: bool,
    pub(crate) password_stdin: bool,
    pub(crate) password: bool,
    pub(crate) keyfile: Option<String>,
    pub(crate) recipient_key: Option<String>,
    pub(crate) insecure_zero_key: bool,
    pub(crate) bootstrap: Option<String>,
    pub(crate) volumes: Vec<String>,
    pub(crate) jobs: Option<usize>,
}

impl ExtractArgs {
    fn extraction_options(&self) -> SafeExtractionOptions {
        SafeExtractionOptions {
            overwrite_existing: self.overwrite,
            restore_policy: self.restore.into(),
            allow_degraded: self.allow_degraded,
            system_authorized: self.restore == CliRestorePolicy::System,
            allow_absolute_symlinks: self.allow_absolute_symlinks,
            sync_published_files: self.fsync,
        }
    }
}

pub(crate) fn resolve_extract_index_entries(opened: &OpenedArchive, requested: &[String]) -> Result<(Vec<ArchiveIndexEntry>, Vec<String>)> {
    if requested.is_empty() {
        return Ok((opened.list_index_entries()?, Vec::new()));
    }

    let mut resolved = Vec::with_capacity(requested.len());
    let mut missing = Vec::new();
    for (path, entry) in opened.lookup_index_entries(requested)? {
        match entry {
            Some(entry) => resolved.push(entry),
            None => missing.push(path),
        }
    }
    Ok((resolved, missing))
}

fn reject_missing_extract_paths(paths: &[String]) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    for path in paths {
        eprintln!("missing archive path: {path}");
    }
    bail!("missing requested archive paths")
}

pub(crate) fn reject_stdout_extract_shape(stdout: bool, path_count: usize) -> Result<()> {
    if stdout && path_count != 1 {
        return Err(anyhow!(FormatError::ReaderUnsupported("--stdout requires exactly one archive path",)));
    }
    Ok(())
}
