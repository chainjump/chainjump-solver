//! Client identities read by monero-wallet-rpc when selecting a remote daemon.

use std::{
    fs::{self, File},
    io::{ErrorKind, Write as _},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, PKCS_RSA_SHA256, RsaKeySize,
};
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

pub(crate) struct WalletTlsIdentity {
    pub(crate) private_key: PathBuf,
    pub(crate) certificate: PathBuf,
}

impl WalletTlsIdentity {
    pub(crate) async fn for_daemon(state_file: &Path, url: &Url) -> Result<Option<Self>> {
        if url.scheme() != "https" {
            return Ok(None);
        }
        // The wallet service can have a different working directory. Hashing the
        // canonical URL also keeps endpoint paths and query strings out of filenames.
        let root = std::path::absolute(state_file.with_added_extension("wallet-tls"))?;
        let provider = hex::encode(Sha256::digest(url.as_str()));
        tokio::task::spawn_blocking(move || Self::load_or_create(&root, &provider))
            .await
            .context("joining wallet TLS identity preparation")?
            .context("preparing wallet daemon TLS identity")
            .map(Some)
    }

    fn load_or_create(root: &Path, provider: &str) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        if let Err(error) = builder.create(root)
            && error.kind() != ErrorKind::AlreadyExists
        {
            return Err(error).context("creating wallet TLS directory");
        }
        let metadata = fs::symlink_metadata(root)?;
        ensure!(metadata.is_dir(), "wallet TLS root must be a directory");
        ensure_private(&metadata)?;

        let directory = root.join(provider);
        if directory.try_exists()? {
            return Self::open(&directory);
        }
        // A second solver command or recovery worker can arrive during cold start.
        // Lock only on a miss, then publish both files together after generation.
        let root_handle = File::open(root)?;
        root_handle.lock()?;
        if directory.try_exists()? {
            return Self::open(&directory);
        }
        let mut stage = tempfile::Builder::new();
        stage.prefix(".creating-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            stage.permissions(fs::Permissions::from_mode(0o700));
        }
        let stage = stage.tempdir_in(root)?;
        let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_4096)?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "Monero wallet RPC client");
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let cert = params.self_signed(&key)?;
        let key_pem = Zeroizing::new(key.serialize_pem());
        write_pem(&stage.path().join("client.key"), key_pem.as_bytes())?;
        write_pem(&stage.path().join("client.crt"), cert.pem().as_bytes())?;
        File::open(stage.path())?.sync_all()?;
        fs::rename(stage.path(), &directory)?;
        root_handle.sync_all()?;
        Self::open(&directory)
    }

    fn open(directory: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(directory)?;
        ensure!(
            metadata.is_dir(),
            "wallet TLS provider path must be a directory"
        );
        ensure_private(&metadata)?;
        let identity = Self {
            private_key: directory.join("client.key"),
            certificate: directory.join("client.crt"),
        };
        for path in [&identity.private_key, &identity.certificate] {
            let metadata = fs::symlink_metadata(path)
                .with_context(|| format!("checking wallet TLS file {}", path.display()))?;
            ensure!(
                metadata.is_file() && metadata.len() > 0,
                "wallet TLS identity requires two nonempty regular files"
            );
            ensure_private(&metadata)?;
        }
        Ok(identity)
    }
}

fn write_pem(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn ensure_private(_metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ensure!(
            _metadata.permissions().mode() & 0o077 == 0,
            "wallet TLS identities require owner-only permissions"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_wallet_tls_creation_publishes_one_matching_key_and_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("solver.json");
        let provider: Url = "https://node.example/daemon?token=private".parse().unwrap();
        let (left, right) = tokio::join!(
            WalletTlsIdentity::for_daemon(&state, &provider),
            WalletTlsIdentity::for_daemon(&state, &provider),
        );
        let left = left.unwrap().unwrap();
        let right = right.unwrap().unwrap();
        assert_eq!(left.private_key, right.private_key);
        assert_eq!(left.certificate, right.certificate);
        assert!(left.private_key.is_absolute());
        assert!(!left.private_key.to_str().unwrap().contains("token"));
        let root = state.with_added_extension("wallet-tls");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        let mut pem = Zeroizing::new(fs::read(&left.private_key).unwrap());
        pem.extend(fs::read(&left.certificate).unwrap());
        let identity = reqwest::Identity::from_pem(&pem).unwrap();
        // rustls checks that the public key in the certificate matches the private key.
        reqwest::Client::builder()
            .identity(identity)
            .build()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for path in [&root, left.private_key.parent().unwrap()] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o700
                );
            }
            for path in [&left.private_key, &left.certificate] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn wallet_tls_rejects_symlinked_or_exposed_files() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("wallet-tls");
        let provider = root.join("provider");
        fs::create_dir_all(&provider).unwrap();
        for path in [&root, &provider] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let external_file = directory.path().join("unrelated");
        fs::write(&external_file, b"sentinel").unwrap();
        write_pem(&provider.join("client.crt"), b"test certificate").unwrap();
        let key = provider.join("client.key");
        symlink(&external_file, &key).unwrap();
        assert!(WalletTlsIdentity::load_or_create(&root, "provider").is_err());
        fs::remove_file(&key).unwrap();
        fs::write(&key, b"test").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(WalletTlsIdentity::load_or_create(&root, "provider").is_err());
        assert_eq!(fs::read(&external_file).unwrap(), b"sentinel");
    }
}
