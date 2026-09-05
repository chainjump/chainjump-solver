use std::{env, path::PathBuf, process::Command};

const REVIEWED_PROTOCOL_REVISION: &str = "19a2be86291e0ac598f016a07c574afc2574737c";

fn main() {
    println!("cargo:rerun-if-changed=../chainjump/Cargo.toml");
    println!("cargo:rerun-if-changed=../chainjump/Cargo.lock");
    println!("cargo:rerun-if-changed=../chainjump/SPECIFICATION.md");
    println!("cargo:rerun-if-changed=../chainjump/crates/protocol");
    println!("cargo:rerun-if-changed=../chainjump/contracts/src");
    println!("cargo:rerun-if-changed=../chainjump/contracts/script");
    println!("cargo:rerun-if-changed=../chainjump/foundry.toml");
    println!("cargo:rerun-if-changed=../chainjump/artifacts/MANIFEST.json");

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let protocol_repository = manifest.join("../chainjump");
    let revision = git(
        &protocol_repository,
        &["rev-parse", "--verify", "HEAD^{commit}"],
    );
    assert_eq!(
        revision, REVIEWED_PROTOCOL_REVISION,
        "chainjump sibling is not the reviewed protocol revision"
    );

    let status = git(
        &protocol_repository,
        &[
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--",
            "SPECIFICATION.md",
            "Cargo.toml",
            "Cargo.lock",
            "crates/protocol",
            "contracts/src",
            "contracts/script",
            "foundry.toml",
            "artifacts/MANIFEST.json",
        ],
    );
    assert!(
        status.is_empty(),
        "reviewed protocol inputs have local changes:\n{status}"
    );
}

fn git(repository: &std::path::Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("failed to run git for {}: {error}", repository.display()));
    assert!(
        output.status.success(),
        "git failed for {}: {}",
        repository.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("git output must be UTF-8")
        .trim()
        .to_owned()
}
