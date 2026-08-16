//! Deterministic runner artifact paths and crash-safe private file installation.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::Config;

const WITNESS_SUFFIX: &str = ".witness";
const SDK_PROOF_SUFFIX: &str = ".proof";
const EVM_PROOF_SUFFIX: &str = ".evm-proof.hex";
const DOWNLOADED_PROOF_SUFFIX: &str = ".network-proof";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactPaths {
    pub witness: PathBuf,
    pub sdk_proof: PathBuf,
    pub evm_proof: PathBuf,
}

impl ArtifactPaths {
    pub fn new(config: &Config, swap_id: [u8; 32]) -> Self {
        let directory = artifact_directory(config);
        let basename = hex::encode(swap_id);
        Self {
            witness: directory.join(format!("{basename}{WITNESS_SUFFIX}")),
            sdk_proof: directory.join(format!("{basename}{SDK_PROOF_SUFFIX}")),
            evm_proof: directory.join(format!("{basename}{EVM_PROOF_SUFFIX}")),
        }
    }

    /// Exact request-specific copy of the bounded bytes returned by the proof
    /// network. It is installed before decoding so every later crash boundary
    /// remains locally recoverable.
    pub fn downloaded_proof(&self, request_id: [u8; 32]) -> PathBuf {
        let mut name = self
            .sdk_proof
            .file_name()
            .expect("constructed SDK proof path must name a file")
            .to_os_string();
        name.push(format!(
            ".{}{DOWNLOADED_PROOF_SUFFIX}",
            hex::encode(request_id)
        ));
        self.sdk_proof.with_file_name(name)
    }

    /// Remove only this completed swap's known files. Unknown files are never
    /// interpreted or deleted by the solver.
    pub fn remove(&self, proof_request_ids: &[[u8; 32]]) -> Result<()> {
        tracing::debug!(
            event = "artifact_cleanup_started",
            witness.path = %self.witness.display(),
            proof_request_count = proof_request_ids.len(),
            "removing only known terminal swap artifacts"
        );
        let downloaded = proof_request_ids
            .iter()
            .map(|request_id| self.downloaded_proof(*request_id))
            .collect::<Vec<_>>();
        for path in [&self.witness, &self.sdk_proof, &self.evm_proof]
            .into_iter()
            .chain(downloaded.iter())
        {
            for candidate in [path.to_path_buf(), private_atomic_temporary_path(path)?] {
                match fs::remove_file(&candidate) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("removing artifact {}", candidate.display()));
                    }
                }
            }
        }
        if let Some(directory) = self.witness.parent() {
            match fs::remove_dir(directory) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                    ) => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("removing empty artifact directory {}", directory.display())
                    });
                }
            }
        }
        tracing::debug!(
            event = "artifact_cleanup_completed",
            witness.path = %self.witness.display(),
            proof_request_count = proof_request_ids.len(),
            "completed known terminal swap artifact cleanup"
        );
        Ok(())
    }
}

/// Install sensitive bytes without ever exposing a partial final file.
///
/// The deterministic temporary path is safe under the one-process deployment
/// rule and lets a retry remove an exact partial file left by a hard kill. The
/// complete temporary file is synced before atomic replacement, then
/// the parent directory is synced before the caller may advance durable state.
pub fn write_private_atomic(path: &Path, bytes: &[u8], description: &str) -> Result<()> {
    tracing::debug!(
        event = "private_artifact_write_started",
        artifact.description = description,
        artifact.path = %path.display(),
        artifact.bytes = bytes.len(),
        "starting crash-safe private artifact write"
    );
    let mut temporary = create_private_atomic_temporary(path, description)?;
    temporary
        .write_all(bytes)
        .with_context(|| format!("writing temporary {description} for {}", path.display()))?;
    temporary
        .flush()
        .with_context(|| format!("flushing temporary {description} for {}", path.display()))?;
    install_private_atomic_temporary(temporary, path, description)?;
    tracing::info!(
        event = "private_artifact_write_completed",
        artifact.description = description,
        artifact.path = %path.display(),
        artifact.bytes = bytes.len(),
        "fsynced and atomically installed private artifact"
    );
    Ok(())
}

/// Create the exact private temporary file used for one final artifact.
/// Specialized serializers can write through the returned path and then call
/// `install_private_atomic_temporary`.
pub fn create_private_atomic_temporary(
    path: &Path,
    description: &str,
) -> Result<tempfile::NamedTempFile> {
    let parent = output_parent(path);
    let parent_was_missing = !parent.exists();
    fs::create_dir_all(parent)
        .with_context(|| format!("creating {description} directory {}", parent.display()))?;
    if parent_was_missing {
        File::open(output_parent(parent))
            .with_context(|| {
                format!(
                    "opening parent of {description} directory {}",
                    output_parent(parent).display()
                )
            })?
            .sync_all()
            .with_context(|| {
                format!(
                    "syncing parent of {description} directory {}",
                    output_parent(parent).display()
                )
            })?;
    }
    remove_stale_private_temporary(path, description)?;
    let temporary_path = private_atomic_temporary_path(path)?;
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(&temporary_path).with_context(|| {
        format!(
            "creating temporary {description} {}",
            temporary_path.display()
        )
    })?;
    tracing::debug!(
        event = "private_artifact_temporary_created",
        artifact.description = description,
        artifact.final_path = %path.display(),
        "created deterministic owner-only partial artifact"
    );
    Ok(tempfile::NamedTempFile::from_parts(
        file,
        tempfile::TempPath::from_path(temporary_path),
    ))
}

/// Sync and atomically install a complete private temporary artifact.
pub fn install_private_atomic_temporary(
    temporary: tempfile::NamedTempFile,
    path: &Path,
    description: &str,
) -> Result<()> {
    let encoded_bytes = temporary
        .as_file()
        .metadata()
        .with_context(|| format!("reading temporary {description} metadata"))?
        .len();
    File::open(temporary.path())
        .with_context(|| {
            format!(
                "opening completed temporary {description} {}",
                temporary.path().display()
            )
        })?
        .sync_all()
        .with_context(|| format!("syncing temporary {description} for {}", path.display()))?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("installing {description} {}", path.display()))?;
    File::open(output_parent(path))
        .with_context(|| {
            format!(
                "opening {description} directory {}",
                output_parent(path).display()
            )
        })?
        .sync_all()
        .with_context(|| {
            format!(
                "syncing {description} directory {}",
                output_parent(path).display()
            )
        })?;
    tracing::debug!(
        event = "private_artifact_installed",
        artifact.description = description,
        artifact.path = %path.display(),
        artifact.bytes = encoded_bytes,
        "synced and atomically installed private artifact"
    );
    Ok(())
}

pub fn private_atomic_temporary_path(path: &Path) -> Result<PathBuf> {
    let mut name = path
        .file_name()
        .with_context(|| format!("artifact path must name a file: {}", path.display()))?
        .to_os_string();
    name.push(".partial");
    Ok(path.with_file_name(name))
}

pub(crate) fn remove_stale_private_temporary(path: &Path, description: &str) -> Result<()> {
    let temporary_path = private_atomic_temporary_path(path)?;
    match fs::remove_file(&temporary_path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "removing temporary {description} {}",
                temporary_path.display()
            )
        }),
    }
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Refuse new exposure when the runner's artifact directory has reached the
/// configured threshold. Existing work is never deleted or interrupted.
pub(crate) fn ensure_artifact_capacity_for_new_bid(config: &Config) -> Result<()> {
    let directory = artifact_directory(config);
    if !directory.exists() {
        tracing::debug!(
            event = "artifact_capacity_checked",
            artifact.directory = %directory.display(),
            artifact.current_bytes = 0,
            artifact.maximum_bytes = config.storage.maximum_artifact_storage_bytes()?,
            "artifact directory does not yet exist"
        );
        return Ok(());
    }
    let mut bytes = 0_u64;
    for entry in fs::read_dir(&directory)
        .with_context(|| format!("reading artifact directory {}", directory.display()))?
    {
        let entry = entry.context("reading artifact directory entry")?;
        let metadata = entry
            .metadata()
            .with_context(|| format!("inspecting artifact {}", entry.path().display()))?;
        if metadata.is_file() {
            bytes = bytes
                .checked_add(metadata.len())
                .context("artifact storage byte count overflow")?;
        }
    }
    let maximum = config.storage.maximum_artifact_storage_bytes()?;
    tracing::debug!(
        event = "artifact_capacity_checked",
        artifact.directory = %directory.display(),
        artifact.current_bytes = bytes,
        artifact.maximum_bytes = maximum,
        artifact.capacity_available = bytes < maximum,
        "checked managed artifact storage before new exposure"
    );
    ensure!(
        bytes < maximum,
        "artifact storage uses {bytes} bytes against the configured {maximum}-byte limit"
    );
    Ok(())
}

fn artifact_directory(config: &Config) -> PathBuf {
    let mut name = config
        .storage
        .state_file
        .file_name()
        .expect("validated state path must name a file")
        .to_os_string();
    name.push(".artifacts");
    config.storage.state_file.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

    use super::{ArtifactPaths, create_private_atomic_temporary};
    use super::{
        ensure_artifact_capacity_for_new_bid, private_atomic_temporary_path, write_private_atomic,
    };
    use crate::Config;

    fn config_with_state(path: &Path) -> Config {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        config.storage.state_file = path.to_path_buf();
        config
    }

    #[test]
    fn atomic_write_replaces_only_after_complete_private_temporary() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("proof.hex");
        write_private_atomic(&path, b"first", "test artifact").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        assert!(!private_atomic_temporary_path(&path).unwrap().exists());

        let partial = private_atomic_temporary_path(&path).unwrap();
        fs::write(&partial, b"torn replacement").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        write_private_atomic(&path, b"second", "test artifact").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert!(!partial.exists());
    }

    #[test]
    fn retry_removes_only_the_exact_stale_partial() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("swap.proof");
        let target_partial = private_atomic_temporary_path(&target).unwrap();
        let unrelated = directory.path().join("unrelated.partial");
        fs::write(&target_partial, b"stale").unwrap();
        fs::write(&unrelated, b"keep").unwrap();

        let temporary = create_private_atomic_temporary(&target, "proof").unwrap();
        assert_eq!(temporary.path(), target_partial);
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
    }

    #[test]
    fn terminal_cleanup_preserves_unknown_files() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_with_state(&directory.path().join("solver.json"));
        let paths = ArtifactPaths::new(&config, [0x11; 32]);
        let request_id = [0x22; 32];
        let downloaded = paths.downloaded_proof(request_id);
        fs::create_dir_all(paths.witness.parent().unwrap()).unwrap();
        for path in [
            &paths.witness,
            &paths.sdk_proof,
            &paths.evm_proof,
            &downloaded,
        ] {
            fs::write(path, b"managed").unwrap();
            fs::write(private_atomic_temporary_path(path).unwrap(), b"partial").unwrap();
        }
        let unknown = paths.witness.parent().unwrap().join("operator-note");
        fs::write(&unknown, b"preserve").unwrap();
        let unknown_download = paths.downloaded_proof([0x33; 32]);
        fs::write(&unknown_download, b"preserve").unwrap();

        paths.remove(&[request_id]).unwrap();
        assert_eq!(fs::read(unknown).unwrap(), b"preserve");
        assert_eq!(fs::read(unknown_download).unwrap(), b"preserve");
        for path in [
            &paths.witness,
            &paths.sdk_proof,
            &paths.evm_proof,
            &downloaded,
        ] {
            assert!(!path.exists());
            assert!(!private_atomic_temporary_path(path).unwrap().exists());
        }
    }

    #[test]
    fn artifact_capacity_blocks_at_the_exact_limit_without_deleting_files() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = config_with_state(&directory.path().join("solver.json"));
        config.storage.maximum_artifact_storage_mib = 1;
        let artifact_directory = directory.path().join("solver.json.artifacts");
        fs::create_dir_all(&artifact_directory).unwrap();
        let artifact = artifact_directory.join("existing");
        fs::write(&artifact, vec![0_u8; 1024 * 1024 - 1]).unwrap();
        ensure_artifact_capacity_for_new_bid(&config).unwrap();

        fs::write(&artifact, vec![0_u8; 1024 * 1024]).unwrap();
        assert!(ensure_artifact_capacity_for_new_bid(&config).is_err());
        assert_eq!(fs::metadata(artifact).unwrap().len(), 1024 * 1024);
    }
}
