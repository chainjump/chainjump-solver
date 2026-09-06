use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use chainjump_solver::CHAINJUMP_PROTOCOL_REVISION;

fn successful(command: &mut Command) -> Output {
    let output = command.output().expect("command starts");
    assert!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn git(repository: &Path, arguments: &[&str]) -> Output {
    successful(
        Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(arguments),
    )
}

fn checked_guard(binary: &Path, solver: &Path) -> String {
    let output = successful(
        Command::new(binary)
            .current_dir(solver)
            .env("CARGO_MANIFEST_DIR", solver),
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 build output");
    assert!(stdout.contains(&format!(
        "cargo:rustc-env=CHAINJUMP_PROTOCOL_REVISION={CHAINJUMP_PROTOCOL_REVISION}"
    )));
    for path in stdout
        .lines()
        .filter_map(|line| line.strip_prefix("cargo:rerun-if-changed="))
    {
        assert!(
            solver.join(path).exists(),
            "watched path is missing: {path}"
        );
    }
    stdout
}

#[test]
fn protocol_guard_binds_exported_pin_and_watches_loose_packed_and_detached_heads() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    let temporary = tempfile::tempdir().expect("temporary fixture");
    let solver = temporary.path().join("solver");
    let protocol = temporary.path().join("chainjump");
    let binary = temporary.path().join("protocol-guard");
    fs::create_dir(&solver).unwrap();
    successful(
        Command::new("rustc")
            .arg("--edition=2024")
            .arg(source.join("build.rs"))
            .arg("-o")
            .arg(&binary),
    );
    successful(
        Command::new("git")
            .args(["clone", "--quiet", "--shared"])
            .arg(source.join("../chainjump"))
            .arg(&protocol),
    );
    git(&protocol, &["switch", "--quiet", "-c", "guard-fixture"]);
    let output = checked_guard(&binary, &solver);
    assert!(output.contains("/.git/HEAD"));
    assert!(output.contains("/.git/refs/heads/guard-fixture"));

    git(&protocol, &["pack-refs", "--all", "--prune"]);
    let output = checked_guard(&binary, &solver);
    assert!(output.contains("/.git/packed-refs"));
    assert!(
        output
            .lines()
            .any(|line| line.ends_with("/.git/refs/heads"))
    );

    // A source-identical commit must still fail the exact-revision check.
    git(
        &protocol,
        &[
            "-c",
            "user.name=Protocol guard test",
            "-c",
            "user.email=protocol-guard@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "Unreviewed source-identical fixture revision",
        ],
    );
    let output = Command::new(&binary)
        .current_dir(&solver)
        .env("CARGO_MANIFEST_DIR", &solver)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("chainjump sibling is not the reviewed protocol revision")
    );

    git(
        &protocol,
        &["switch", "--quiet", "--detach", CHAINJUMP_PROTOCOL_REVISION],
    );
    checked_guard(&binary, &solver);
    let specification = protocol.join("SPECIFICATION.md");
    let mut contents = fs::read_to_string(&specification).unwrap();
    contents.push_str("\nUnreviewed fixture change\n");
    fs::write(specification, contents).unwrap();
    let output = Command::new(&binary)
        .current_dir(&solver)
        .env("CARGO_MANIFEST_DIR", &solver)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("reviewed protocol inputs have local changes")
    );
}
