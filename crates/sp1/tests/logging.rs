use std::{fs, os::unix::fs::PermissionsExt as _, process::Command};

#[test]
fn solver_binary_emits_private_parseable_json_log() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("state")).unwrap();
    let config = format!("{}/../../config/example.toml", env!("CARGO_MANIFEST_DIR"));
    let swap_id = format!("0x{}", "00".repeat(32));

    let output = Command::new(env!("CARGO_BIN_EXE_chainjump-solver"))
        .current_dir(directory.path())
        .args(["--config", &config, "status", &swap_id])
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
