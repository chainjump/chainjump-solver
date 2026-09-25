use std::{fs, os::unix::fs::PermissionsExt as _, process::Command};

#[test]
fn account_diagnostic_does_not_initialize_ethereum_or_swap_state() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("state")).unwrap();
    let config = format!("{}/../../config/example.toml", env!("CARGO_MANIFEST_DIR"));

    // No Ethereum key, deployment, wallet credentials, or guest is present.
    // Account loads its embedded key, then reaches SP1's fail-closed ELF check
    // without initializing network clients or opening mutable swap state.
    let output = Command::new(env!("CARGO_BIN_EXE_chainjump-prover"))
        .current_dir(directory.path())
        .args(["--config", &config, "account"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("sp1_program_key_loaded"), "{stderr}");
    assert!(stderr.contains("reading guest ELF"), "{stderr}");
    assert!(!stderr.contains("sp1_clients_initializing"), "{stderr}");
    assert!(!stderr.contains("process_clients_initializing"), "{stderr}");
    assert!(!directory.path().join("state/solver-state.json").exists());
}

#[test]
fn solver_binary_emits_private_parseable_json_log() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("state")).unwrap();
    // Direct file logging is optional; the deployment example uses stderr.
    let config = directory.path().join("solver.toml");
    let example = include_str!("../../../config/example.toml");
    fs::write(
        &config,
        example.replacen("[logging]\n", "[logging]\nfile = \"state/solver.log\"\n", 1),
    )
    .unwrap();
    let swap_id = format!("0x{}", "00".repeat(32));

    let output = Command::new(env!("CARGO_BIN_EXE_chainjump-solver"))
        .current_dir(directory.path())
        .arg("--config")
        .arg(&config)
        .args(["status", &swap_id])
        .output()
        .unwrap();
    assert!(!output.status.success());

    let path = directory.path().join("state/solver.log");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let encoded = fs::read_to_string(path).unwrap();
    let events = encoded
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    let started = events
        .iter()
        .find(|event| event["event"] == "process_started")
        .unwrap();
    assert_eq!(started["logging.redact_urls"], false);
    assert!(
        events
            .iter()
            .any(|event| event["event"] == "process_failed")
    );
    assert!(events.iter().all(|event| {
        event.get("timestamp").is_some()
            && event.get("level").is_some()
            && event.get("target").is_some()
            && event.get("filename").is_some()
            && event.get("line_number").is_some()
    }));
}
