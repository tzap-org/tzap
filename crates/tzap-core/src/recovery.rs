//! Recovery facts shared by archive clients. Header inspection is a hint;
//! the recovery reader still authenticates the volume set before use.

use std::error::Error;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::format::{AeadAlgo, FormatError, KdfAlgo};
use crate::reader::volume::{discovery_header_hint, read_at_open_headers, validate_volume_set_identity};
use crate::reader::ArchiveReadAt;
use crate::wire::{CryptoHeader, VolumeHeader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryErrorKind {
    PasswordRequired,
    HeaderAuthentication,
    RecipientKeyRequired,
    KeySourceMismatch,
    UnidentifiedPrimary,
    TruncatedVolume,
    Archive,
    Other,
}

impl RecoveryErrorKind {
    /// Whether trying independent file recovery may help after this repair failure.
    pub fn permits_salvage(self) -> bool {
        matches!(self, Self::HeaderAuthentication | Self::TruncatedVolume | Self::Archive)
    }

    /// Runs the archive probe only for failures that independent file recovery may help.
    pub fn offers_salvage(self, inspect: impl FnOnce() -> SalvageEligibility) -> bool {
        self.permits_salvage() && inspect().can_attempt()
    }
}

/// Classifies recovery errors without interpreting diagnostic text. Header
/// authentication failure can indicate a rejected key or damaged metadata.
pub fn classify_recovery_error(error: &(dyn Error + 'static)) -> RecoveryErrorKind {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(format) = error.downcast_ref::<FormatError>() {
            return match format {
                FormatError::HmacMismatch { structure: "CryptoHeader" } => RecoveryErrorKind::HeaderAuthentication,
                FormatError::ArchiveKeySourceMismatch { archive_kdf: KdfAlgo::Argon2id } => RecoveryErrorKind::PasswordRequired,
                FormatError::ArchiveKeySourceMismatch { archive_kdf: KdfAlgo::RecipientWrap } => RecoveryErrorKind::RecipientKeyRequired,
                FormatError::ArchiveKeySourceMismatch { .. } => RecoveryErrorKind::KeySourceMismatch,
                FormatError::UnidentifiedDiscoveryPrimary => RecoveryErrorKind::UnidentifiedPrimary,
                _ => RecoveryErrorKind::Archive,
            };
        }
        if error.downcast_ref::<io::Error>().is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof) {
            return RecoveryErrorKind::TruncatedVolume;
        }
        current = error.source();
    }
    RecoveryErrorKind::Other
}

/// A required salvage input could not be opened.
#[derive(Debug, thiserror::Error)]
#[error("failed to read archive {}", path.display())]
pub struct SalvageInputError {
    pub path: PathBuf,
    #[source]
    pub source: io::Error,
}

/// Opens the available salvage volumes in input order. Discovery requires the
/// selected first file so the reader can establish archive identity. Unreadable
/// siblings (or explicitly listed files) are reported and omitted.
pub fn open_salvage_volume_files<P: AsRef<Path>>(
    paths: &[P],
    autodiscovered: bool,
    mut skipped: impl FnMut(&Path, &io::Error),
) -> Result<Vec<(&P, File)>, SalvageInputError> {
    let mut files = Vec::with_capacity(paths.len());
    let mut first_error = None;
    for (index, path) in paths.iter().enumerate() {
        match File::open(path) {
            Ok(file) => files.push((path, file)),
            Err(source) => {
                let path = path.as_ref();
                if autodiscovered && index == 0 {
                    return Err(SalvageInputError { path: path.to_path_buf(), source });
                }
                skipped(path, &source);
                first_error.get_or_insert_with(|| SalvageInputError { path: path.to_path_buf(), source });
            }
        }
    }
    if files.is_empty() {
        return Err(first_error.unwrap_or_else(|| SalvageInputError {
            path: PathBuf::new(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "at least one archive volume is required"),
        }));
    }
    Ok(files)
}

/// Key sources an application can supply to the salvage reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SalvageKeySupport {
    PassphraseOnly,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SalvageEligibility {
    Eligible,
    Unsupported,
    Unknown,
}

impl SalvageEligibility {
    /// Missing or damaged public metadata should not prevent an attempt.
    pub fn can_attempt(self) -> bool {
        self != Self::Unsupported
    }
}

/// Evaluates a parsed crypto profile against the caller's key support.
pub fn salvage_eligibility(encryption: AeadAlgo, key_derivation: KdfAlgo, support: SalvageKeySupport) -> SalvageEligibility {
    if encryption.is_encrypted() && (support == SalvageKeySupport::All || key_derivation == KdfAlgo::Argon2id) {
        SalvageEligibility::Eligible
    } else {
        SalvageEligibility::Unsupported
    }
}

/// Inspects the selected volume followed by its candidate siblings. A readable
/// archive identity anchors the probe even when its crypto header is damaged.
/// Only matching profiles count. Unreadable candidates are ignored, and
/// conflicting profiles or a missing anchor leave the result inconclusive.
/// The recovery reader separately authenticates all inputs before extraction.
pub fn inspect_salvage_volume_set<R: ArchiveReadAt>(readers: impl IntoIterator<Item = Option<R>>, support: SalvageKeySupport) -> SalvageEligibility {
    let mut readers = readers.into_iter();
    let Some(Some(primary)) = readers.next() else {
        return SalvageEligibility::Unknown;
    };
    let Some(identity) = discovery_header_hint(&primary) else {
        return SalvageEligibility::Unknown;
    };
    let mut profile = None;
    for reader in std::iter::once(primary).chain(readers.flatten()) {
        let Some(candidate) = matching_crypto_profile(&identity, &reader) else {
            continue;
        };
        if profile.is_some_and(|previous| previous != candidate) {
            return SalvageEligibility::Unknown;
        }
        profile = Some(candidate);
    }
    profile.map_or(SalvageEligibility::Unknown, |(encryption, kdf)| salvage_eligibility(encryption, kdf, support))
}

fn matching_crypto_profile(identity: &VolumeHeader, reader: &dyn ArchiveReadAt) -> Option<(AeadAlgo, KdfAlgo)> {
    let (volume, bytes) = read_at_open_headers(reader).ok()?;
    validate_volume_set_identity(identity, &volume).ok()?;
    let header = CryptoHeader::parse(&bytes, volume.crypto_header_length).ok()?;
    (header.fixed.stripe_width == volume.stripe_width && volume.stripe_width == identity.stripe_width)
        .then_some((header.fixed.aead_algo, header.fixed.kdf_algo))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_policy_distinguishes_credentials_from_damaged_metadata() {
        assert_eq!(classify_recovery_error(&FormatError::HmacMismatch { structure: "CryptoHeader" }), RecoveryErrorKind::HeaderAuthentication);
        assert_eq!(classify_recovery_error(&FormatError::HmacMismatch { structure: "ManifestFooter" }), RecoveryErrorKind::Archive);
        assert_eq!(classify_recovery_error(&FormatError::ArchiveKeySourceMismatch { archive_kdf: KdfAlgo::Argon2id }), RecoveryErrorKind::PasswordRequired);
        assert!(RecoveryErrorKind::HeaderAuthentication.permits_salvage());
        assert!(!RecoveryErrorKind::PasswordRequired.permits_salvage());
    }

    #[test]
    fn recovery_policy_keeps_the_discovery_anchor_and_skips_unreadable_siblings() {
        let workspace = tempfile::tempdir().unwrap();
        let readable = workspace.path().join("readable.tzap");
        let unavailable = workspace.path().join("unavailable.tzap");
        File::create(&readable).unwrap();

        let mut skipped = Vec::new();
        let paths = [&readable, &unavailable];
        let opened = open_salvage_volume_files(&paths, true, |path, _| skipped.push(path.to_path_buf())).unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].0, &&readable);
        assert_eq!(skipped, vec![unavailable.clone()]);

        let paths = [&unavailable, &readable];
        assert_eq!(open_salvage_volume_files(&paths, true, |_, _| {}).unwrap_err().path, unavailable);
        assert_eq!(open_salvage_volume_files(&paths, false, |_, _| {}).unwrap()[0].0, &&readable);
    }

    #[test]
    fn recovery_policy_respects_the_clients_supported_key_sources() {
        let encrypted = AeadAlgo::XChaCha20Poly1305;
        assert_eq!(salvage_eligibility(encrypted, KdfAlgo::Argon2id, SalvageKeySupport::PassphraseOnly), SalvageEligibility::Eligible);
        assert_eq!(salvage_eligibility(encrypted, KdfAlgo::RecipientWrap, SalvageKeySupport::PassphraseOnly), SalvageEligibility::Unsupported);
        assert_eq!(salvage_eligibility(encrypted, KdfAlgo::RecipientWrap, SalvageKeySupport::All), SalvageEligibility::Eligible);
        assert_eq!(salvage_eligibility(AeadAlgo::None, KdfAlgo::None, SalvageKeySupport::All), SalvageEligibility::Unsupported);
        assert!(SalvageEligibility::Unknown.can_attempt());
    }
}
