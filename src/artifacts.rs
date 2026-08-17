//! Deterministic runner artifact paths and crash-safe private file installation.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::{Config, state::SwapRecord};

const WITNESS_SUFFIX: &str = ".witness";
const SDK_PROOF_SUFFIX: &str = ".proof";
const EVM_PROOF_SUFFIX: &str = ".evm-proof.hex";
const DOWNLOADED_PROOF_SUFFIX: &str = ".network-proof";

trait ArtifactFilesystem {
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    fn sync_directory(&self, path: &Path) -> io::Result<()>;
    fn remove_directory(&self, path: &Path) -> io::Result<()>;
}

struct OperatingSystemArtifactFilesystem;

impl ArtifactFilesystem for OperatingSystemArtifactFilesystem {
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn sync_directory(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }

    fn remove_directory(&self, path: &Path) -> io::Result<()> {
        fs::remove_dir(path)
    }
}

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

    /// Verify that this swap's deterministic files cannot collide with an
    /// operational file or an artifact already owned by another durable swap.
    #[doc(hidden)]
    pub fn ensure_available_for_swap(
        &self,
        config: &Config,
        swaps: &BTreeMap<String, SwapRecord>,
        swap_id: [u8; 32],
    ) -> Result<()> {
        let targets = artifact_write_targets([
            (&self.witness, "witness"),
            (&self.sdk_proof, "SDK proof"),
            (&self.evm_proof, "EVM proof"),
        ])?;
        ensure_targets_available_for_swap(config, swaps, swap_id, &targets)
    }

    /// Verify one request-specific recovery copy before contacting the proof
    /// network for that known request ID.
    #[doc(hidden)]
    pub fn ensure_downloaded_proof_available_for_swap(
        &self,
        config: &Config,
        swaps: &BTreeMap<String, SwapRecord>,
        swap_id: [u8; 32],
        request_id: [u8; 32],
    ) -> Result<()> {
        let recovery = self.downloaded_proof(request_id);
        let targets = artifact_write_targets([(&recovery, "downloaded proof")])?;
        ensure_targets_available_for_swap(config, swaps, swap_id, &targets)
    }

    pub(crate) fn ensure_removable_for_swap(
        &self,
        config: &Config,
        swaps: &BTreeMap<String, SwapRecord>,
        swap_id: [u8; 32],
        proof_request_ids: &[[u8; 32]],
    ) -> Result<()> {
        let mut targets = artifact_write_targets([
            (&self.witness, "witness"),
            (&self.sdk_proof, "SDK proof"),
            (&self.evm_proof, "EVM proof"),
        ])?;
        for request_id in proof_request_ids {
            let recovery = self.downloaded_proof(*request_id);
            targets.extend(artifact_write_targets([(&recovery, "downloaded proof")])?);
        }
        ensure_targets_available_for_swap(config, swaps, swap_id, &targets)
    }

    /// Remove only this completed swap's known files. Unknown files are never
    /// interpreted or deleted by the solver. Success means every unlink is
    /// directory-durable, including removal of the artifact directory itself.
    pub fn remove(&self, proof_request_ids: &[[u8; 32]]) -> Result<()> {
        self.remove_with(proof_request_ids, &OperatingSystemArtifactFilesystem)
    }

    fn remove_with<F: ArtifactFilesystem>(
        &self,
        proof_request_ids: &[[u8; 32]],
        filesystem: &F,
    ) -> Result<()> {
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
                match filesystem.remove_file(&candidate) {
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
            let directory_removed_or_absent = match filesystem.sync_directory(directory) {
                Ok(()) => match filesystem.remove_directory(directory) {
                    Ok(()) => true,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => true,
                    Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => false,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("removing empty artifact directory {}", directory.display())
                        });
                    }
                },
                // A retry after remove_dir succeeded but its parent fsync failed
                // observes no artifact directory. Syncing the containing
                // directory now establishes that absence before state ownership
                // may be forgotten.
                Err(error) if error.kind() == io::ErrorKind::NotFound => true,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "syncing artifact directory after removing terminal files {}",
                            directory.display()
                        )
                    });
                }
            };
            if directory_removed_or_absent {
                filesystem
                    .sync_directory(output_parent(directory))
                    .with_context(|| {
                        format!(
                            "syncing parent of removed or absent artifact directory {}",
                            output_parent(directory).display()
                        )
                    })?;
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
    let parent_link_metadata = fs::symlink_metadata(parent).with_context(|| {
        format!(
            "reading {description} directory metadata {}",
            parent.display()
        )
    })?;
    ensure!(
        !parent_link_metadata.file_type().is_symlink(),
        "{description} directory must not be a symlink: {}",
        parent.display()
    );
    ensure!(
        parent_link_metadata.is_dir(),
        "{description} parent is not a directory: {}",
        parent.display()
    );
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

/// Reserve the complete managed artifact directory for solver-owned files.
/// This includes partial and request-specific recovery artifacts whose names
/// are not all known when configuration is loaded.
pub(crate) fn ensure_operational_paths_outside_artifact_directory(
    config: &Config,
    config_path: Option<&Path>,
) -> Result<()> {
    let configured_directory = artifact_directory(config);
    match fs::symlink_metadata(&configured_directory) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink(),
                "managed artifact directory must not be a symlink: {}",
                configured_directory.display()
            );
            ensure!(
                metadata.is_dir(),
                "managed artifact path is not a directory: {}",
                configured_directory.display()
            );
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "inspecting managed artifact directory {}",
                    configured_directory.display()
                )
            });
        }
    }
    let directory = resolve_path(&configured_directory)?;
    let mut protected = vec![
        (config_path, "loaded configuration file"),
        (
            Some(config.storage.state_file.as_path()),
            "solver state file",
        ),
        (
            Some(config.ethereum.signer_key_file.as_path()),
            "Ethereum signer key file",
        ),
        (
            Some(config.proof.requester_key_file.as_path()),
            "SP1 requester key file",
        ),
        (
            Some(config.proof.elf_path.as_path()),
            "reviewed SP1 guest ELF",
        ),
        (
            config.monero.wallet_rpc_password_file.as_deref(),
            "wallet RPC password file",
        ),
        (config.logging.file.as_deref(), "logging file"),
    ];
    for (path, description) in protected.drain(..) {
        let Some(path) = path else {
            continue;
        };
        let path = resolve_path(path)?;
        ensure!(
            !path.starts_with(&directory),
            "{description} must be outside the managed artifact directory {}",
            directory.display()
        );
    }
    Ok(())
}

fn artifact_write_targets<const N: usize>(
    artifacts: [(&Path, &'static str); N],
) -> Result<Vec<(PathBuf, &'static str)>> {
    let mut targets = Vec::with_capacity(N * 2);
    for (path, description) in artifacts {
        targets.push((path.to_path_buf(), description));
        targets.push((
            private_atomic_temporary_path(path)?,
            match description {
                "witness" => "witness partial",
                "SDK proof" => "SDK proof partial",
                "EVM proof" => "EVM proof partial",
                "downloaded proof" => "downloaded proof partial",
                _ => "artifact partial",
            },
        ));
    }
    Ok(targets)
}

fn ensure_targets_available_for_swap(
    config: &Config,
    swaps: &BTreeMap<String, SwapRecord>,
    swap_id: [u8; 32],
    targets: &[(PathBuf, &'static str)],
) -> Result<()> {
    ensure_operational_paths_outside_artifact_directory(config, None)?;
    let owner = format!("0x{}", hex::encode(swap_id));
    for (index, (left, left_description)) in targets.iter().enumerate() {
        for (right, right_description) in targets.iter().skip(index + 1) {
            ensure!(
                !paths_alias(left, right)?,
                "{left_description} path aliases the {right_description} path"
            );
        }
    }

    for (other_swap, record) in swaps {
        if other_swap == &owner {
            continue;
        }
        for (owned, owned_description) in [
            (record.witness_path.as_deref(), "witness"),
            (record.sdk_proof_path.as_deref(), "SDK proof"),
            (record.evm_proof_path.as_deref(), "EVM proof"),
        ] {
            let Some(owned) = owned else {
                continue;
            };
            let owned_targets = artifact_write_targets([(owned, owned_description)])?;
            for (target, target_description) in targets {
                for (owned_target, _) in &owned_targets {
                    ensure!(
                        !paths_alias(target, owned_target)?,
                        "swap {owner} {target_description} path aliases swap {other_swap}'s {owned_description} artifact"
                    );
                }
            }
        }
    }
    Ok(())
}

fn paths_alias(left: &Path, right: &Path) -> Result<bool> {
    if resolve_path(left)? == resolve_path(right)? {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if let (Ok(left), Ok(right)) = (fs::metadata(left), fs::metadata(right)) {
            return Ok(left.dev() == right.dev() && left.ino() == right.ino());
        }
    }
    Ok(false)
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolving current directory for artifact path validation")?
            .join(path)
    };
    resolve_absolute_path(&normalize_path(&absolute))
}

fn resolve_absolute_path(path: &Path) -> Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .context("artifact path must have an existing filesystem ancestor")?;
            let file_name = path
                .file_name()
                .context("artifact path must name a file or directory")?;
            Ok(resolve_absolute_path(parent)?.join(file_name))
        }
        Err(error) => Err(error).with_context(|| format!("resolving path {}", path.display())),
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            component => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        fs, io,
        os::unix::fs::PermissionsExt as _,
        path::{Path, PathBuf},
    };

    use super::{
        ArtifactFilesystem, ArtifactPaths, create_private_atomic_temporary,
        ensure_operational_paths_outside_artifact_directory,
    };
    use super::{
        ensure_artifact_capacity_for_new_bid, private_atomic_temporary_path, write_private_atomic,
    };
    use crate::{Config, state::SwapRecord};

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum ArtifactOperation {
        RemoveFile(PathBuf),
        SyncDirectory(PathBuf),
        RemoveDirectory(PathBuf),
    }

    #[derive(Default)]
    struct RecordingArtifactFilesystem {
        operations: RefCell<Vec<ArtifactOperation>>,
        fail_sync_once: RefCell<Option<PathBuf>>,
    }

    impl RecordingArtifactFilesystem {
        fn failing_sync_once(path: PathBuf) -> Self {
            Self {
                fail_sync_once: RefCell::new(Some(path)),
                ..Self::default()
            }
        }
    }

    impl ArtifactFilesystem for RecordingArtifactFilesystem {
        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.operations
                .borrow_mut()
                .push(ArtifactOperation::RemoveFile(path.to_path_buf()));
            fs::remove_file(path)
        }

        fn sync_directory(&self, path: &Path) -> io::Result<()> {
            self.operations
                .borrow_mut()
                .push(ArtifactOperation::SyncDirectory(path.to_path_buf()));
            if self.fail_sync_once.borrow().as_deref() == Some(path) {
                self.fail_sync_once.borrow_mut().take();
                return Err(io::Error::other("injected artifact directory sync failure"));
            }
            std::fs::File::open(path)?.sync_all()
        }

        fn remove_directory(&self, path: &Path) -> io::Result<()> {
            self.operations
                .borrow_mut()
                .push(ArtifactOperation::RemoveDirectory(path.to_path_buf()));
            fs::remove_dir(path)
        }
    }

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
    fn operational_files_cannot_live_in_the_managed_artifact_directory() {
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("solver.toml");
        let config = config_with_state(&directory.path().join("solver.json"));
        let paths = ArtifactPaths::new(&config, [0x11; 32]);

        let error =
            ensure_operational_paths_outside_artifact_directory(&config, Some(&paths.witness))
                .unwrap_err();
        assert!(error.to_string().contains("loaded configuration file"));

        let mut signer_collision = config.clone();
        signer_collision.ethereum.signer_key_file = paths.witness.clone();
        let error = ensure_operational_paths_outside_artifact_directory(
            &signer_collision,
            Some(&config_path),
        )
        .unwrap_err();
        assert!(error.to_string().contains("Ethereum signer key file"));

        let mut requester_collision = config.clone();
        requester_collision.proof.requester_key_file = paths.sdk_proof.clone();
        let error = ensure_operational_paths_outside_artifact_directory(
            &requester_collision,
            Some(&config_path),
        )
        .unwrap_err();
        assert!(error.to_string().contains("SP1 requester key file"));

        let mut password_collision = config.clone();
        password_collision.monero.wallet_rpc_password_file = Some(paths.evm_proof.clone());
        let error = ensure_operational_paths_outside_artifact_directory(
            &password_collision,
            Some(&config_path),
        )
        .unwrap_err();
        assert!(error.to_string().contains("wallet RPC password file"));

        let mut elf_collision = config.clone();
        elf_collision.proof.elf_path = paths.witness.clone();
        let error =
            ensure_operational_paths_outside_artifact_directory(&elf_collision, Some(&config_path))
                .unwrap_err();
        assert!(error.to_string().contains("reviewed SP1 guest ELF"));

        let mut log_collision = config;
        log_collision.logging.file = Some(paths.sdk_proof);
        let error =
            ensure_operational_paths_outside_artifact_directory(&log_collision, Some(&config_path))
                .unwrap_err();
        assert!(error.to_string().contains("logging file"));
    }

    #[test]
    fn another_swap_cannot_own_a_managed_output_or_its_hard_link() {
        let directory = tempfile::tempdir().unwrap();
        let config = config_with_state(&directory.path().join("solver.json"));
        let current_swap = [0x11; 32];
        let other_swap = [0x22; 32];
        let current = ArtifactPaths::new(&config, current_swap);
        let mut swaps = std::collections::BTreeMap::new();
        let other = SwapRecord {
            witness_path: Some(current.witness.clone()),
            ..SwapRecord::default()
        };
        swaps.insert(format!("0x{}", hex::encode(other_swap)), other);
        let error = current
            .ensure_available_for_swap(&config, &swaps, current_swap)
            .unwrap_err();
        assert!(error.to_string().contains("aliases swap"));

        fs::create_dir_all(current.witness.parent().unwrap()).unwrap();
        fs::write(&current.witness, b"current witness").unwrap();
        let hard_link = directory.path().join("legacy-other-swap-artifact");
        fs::hard_link(&current.witness, &hard_link).unwrap();
        let other = SwapRecord {
            sdk_proof_path: Some(hard_link),
            ..SwapRecord::default()
        };
        swaps.insert(format!("0x{}", hex::encode(other_swap)), other);
        let error = current
            .ensure_available_for_swap(&config, &swaps, current_swap)
            .unwrap_err();
        assert!(error.to_string().contains("aliases swap"));

        let request_id = [0x33; 32];
        let recovery = current.downloaded_proof(request_id);
        swaps.clear();
        let other = SwapRecord {
            evm_proof_path: Some(recovery),
            ..SwapRecord::default()
        };
        swaps.insert(format!("0x{}", hex::encode(other_swap)), other);
        let error = current
            .ensure_downloaded_proof_available_for_swap(&config, &swaps, current_swap, request_id)
            .unwrap_err();
        assert!(error.to_string().contains("aliases swap"));
        let error = current
            .ensure_removable_for_swap(&config, &swaps, current_swap, &[request_id])
            .unwrap_err();
        assert!(error.to_string().contains("aliases swap"));
    }

    #[test]
    fn private_artifact_directory_must_not_be_a_symlink() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target");
        fs::create_dir(&target).unwrap();
        let link = directory.path().join("artifacts");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let output = link.join("proof");
        let error = create_private_atomic_temporary(&output, "proof").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("directory must not be a symlink")
        );
        assert!(fs::read_dir(target).unwrap().next().is_none());

        let config = config_with_state(&directory.path().join("solver.json"));
        let managed_link = directory.path().join("solver.json.artifacts");
        std::os::unix::fs::symlink(directory.path(), &managed_link).unwrap();
        let error = ensure_operational_paths_outside_artifact_directory(&config, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("managed artifact directory must not be a symlink")
        );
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

        let artifact_directory = paths.witness.parent().unwrap().to_path_buf();
        let state_directory = artifact_directory.parent().unwrap().to_path_buf();
        let recording = RecordingArtifactFilesystem::default();
        paths.remove_with(&[request_id], &recording).unwrap();
        assert_eq!(fs::read(&unknown).unwrap(), b"preserve");
        assert_eq!(fs::read(&unknown_download).unwrap(), b"preserve");
        for path in [
            &paths.witness,
            &paths.sdk_proof,
            &paths.evm_proof,
            &downloaded,
        ] {
            assert!(!path.exists());
            assert!(!private_atomic_temporary_path(path).unwrap().exists());
        }
        let operations = recording.operations.borrow();
        let last_file_removal = operations
            .iter()
            .rposition(|operation| matches!(operation, ArtifactOperation::RemoveFile(_)))
            .unwrap();
        let directory_sync = operations
            .iter()
            .position(|operation| {
                operation == &ArtifactOperation::SyncDirectory(artifact_directory.clone())
            })
            .unwrap();
        let directory_removal = operations
            .iter()
            .position(|operation| {
                operation == &ArtifactOperation::RemoveDirectory(artifact_directory.clone())
            })
            .unwrap();
        assert!(last_file_removal < directory_sync && directory_sync < directory_removal);
        assert!(!operations.contains(&ArtifactOperation::SyncDirectory(state_directory.clone())));
        drop(operations);

        fs::remove_file(&unknown).unwrap();
        fs::remove_file(&unknown_download).unwrap();
        let retry = RecordingArtifactFilesystem::failing_sync_once(state_directory.clone());
        let error = paths.remove_with(&[], &retry).unwrap_err();
        assert!(format!("{error:#}").contains("injected artifact directory sync failure"));
        assert!(!artifact_directory.exists());
        let operations = retry.operations.borrow();
        let directory_sync = operations
            .iter()
            .position(|operation| {
                operation == &ArtifactOperation::SyncDirectory(artifact_directory.clone())
            })
            .unwrap();
        let directory_removal = operations
            .iter()
            .position(|operation| {
                operation == &ArtifactOperation::RemoveDirectory(artifact_directory.clone())
            })
            .unwrap();
        let parent_sync = operations
            .iter()
            .position(|operation| {
                operation == &ArtifactOperation::SyncDirectory(state_directory.clone())
            })
            .unwrap();
        assert!(directory_sync < directory_removal && directory_removal < parent_sync);
        drop(operations);

        // Once remove_dir has succeeded, a retry sees the directory absent and
        // must still fsync its parent before reporting durable success.
        paths.remove_with(&[], &retry).unwrap();
        assert_eq!(
            retry.operations.borrow().last(),
            Some(&ArtifactOperation::SyncDirectory(state_directory))
        );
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
