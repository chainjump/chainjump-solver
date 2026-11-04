use std::{env, path::PathBuf, process::Command};

const REVIEWED_PROTOCOL_REVISION: &str = "580458917f22f206448d03af346aca75faacbf51";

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
    // A documentation/evidence-only commit can leave every watched source
    // unchanged. Watch the resolved Git references too, including worktrees.
    let head_reference = git(
        &protocol_repository,
        &["rev-parse", "--symbolic-full-name", "HEAD"],
    );
    for reference in ["HEAD", head_reference.as_str(), "packed-refs"] {
        let path = PathBuf::from(git(
            &protocol_repository,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                reference,
            ],
        ));
        if reference == "packed-refs" && !path.exists() {
            continue;
        }
        // Packed branches may not have a loose reference yet. Watch the
        // nearest existing directory for its creation, not a missing file
        // (which would make Cargo rerun this script on every invocation).
        let watched = path
            .ancestors()
            .find(|candidate| candidate.exists())
            .expect("Git reference must have an existing parent directory");
        println!("cargo:rerun-if-changed={}", watched.display());
    }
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
    // Export the checked pin so the library cannot advertise a different one.
    println!("cargo:rustc-env=CHAINJUMP_PROTOCOL_REVISION={REVIEWED_PROTOCOL_REVISION}");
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
