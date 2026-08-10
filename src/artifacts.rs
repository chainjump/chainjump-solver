//! Deterministic runner artifact paths and crash-safe private file installation.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use crate::Config;

#[cfg(feature = "network-prover")]
const WITNESS_SUFFIX: &str = ".witness";
#[cfg(feature = "network-prover")]
const SDK_PROOF_SUFFIX: &str = ".proof";
#[cfg(feature = "network-prover")]
const EVM_PROOF_SUFFIX: &str = ".evm-proof.hex";

#[cfg(feature = "network-prover")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ArtifactPaths {
    pub witness: PathBuf,
    pub sdk_proof: PathBuf,
    pub evm_proof: PathBuf,
}

#[cfg(feature = "network-prover")]
impl ArtifactPaths {
    pub(crate) fn new(config: &Config, swap_id: [u8; 32]) -> Self {
        let directory = artifact_directory(config);
        let basename = hex::encode(swap_id);
        Self {
            witness: directory.join(format!("{basename}{WITNESS_SUFFIX}")),
            sdk_proof: directory.join(format!("{basename}{SDK_PROOF_SUFFIX}")),
            evm_proof: directory.join(format!("{basename}{EVM_PROOF_SUFFIX}")),
        }
    }

    /// Remove only this completed swap's known files. Unknown files are never
    /// interpreted or deleted by the solver.
    pub(crate) fn remove(&self) -> Result<()> {
        for path in [&self.witness, &self.sdk_proof, &self.evm_proof] {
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
        Ok(())
    }
}

/// Install sensitive bytes without ever exposing a partial final file.
///
/// The deterministic temporary path is safe under the one-process deployment
/// rule and lets a retry remove an exact partial file left by a hard kill. The
/// complete temporary file is synced before atomic replacement, then
/// the parent directory is synced before the caller may advance durable state.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8], description: &str) -> Result<()> {
    let mut temporary = create_private_atomic_temporary(path, description)?;
    temporary
        .write_all(bytes)
        .with_context(|| format!("writing temporary {description} for {}", path.display()))?;
    temporary
        .flush()
        .with_context(|| format!("flushing temporary {description} for {}", path.display()))?;
    install_private_atomic_temporary(temporary, path, description)
}

/// Create the exact private temporary file used for one final artifact.
/// Specialized serializers can write through the returned path and then call
/// `install_private_atomic_temporary`.
pub(crate) fn create_private_atomic_temporary(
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
    Ok(tempfile::NamedTempFile::from_parts(
        file,
        tempfile::TempPath::from_path(temporary_path),
    ))
}

/// Sync and atomically install a complete private temporary artifact.
pub(crate) fn install_private_atomic_temporary(
    temporary: tempfile::NamedTempFile,
    path: &Path,
    description: &str,
) -> Result<()> {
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
        })
}

pub(crate) fn private_atomic_temporary_path(path: &Path) -> Result<PathBuf> {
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
