use std::{fs, os::unix::fs::PermissionsExt as _, path::Path, process::Command};

fn fixture() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let key = state.join("ethereum.key");
    fs::write(&key, format!("{}\n", "01".repeat(32))).unwrap();
    fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
    directory
}

fn invoke(directory: &Path, arguments: &[&str]) -> std::process::Output {
    let config = format!("{}/../../config/example.toml", env!("CARGO_MANIFEST_DIR"));
    Command::new(env!("CARGO_BIN_EXE_chainjump-solver"))
        .current_dir(directory)
        .args(["--config", &config])
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn initialization_is_offline_and_refuses_to_replace_a_checkpoint() {
    let directory = fixture();
    let path = directory.path().join("state/solver-state.json");
    // The guest, requester key, and wallet credentials deliberately do not exist.
    assert!(invoke(directory.path(), &["check-config"]).status.success());
    assert!(!path.exists());
    let initialized = invoke(directory.path(), &["init-state"]);
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let original = fs::read(&path).unwrap();
    let state: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(state["chain_id"], 1);
    assert_eq!(
        state["contract_address"],
        "0x1111111111111111111111111111111111111111"
    );
    assert_eq!(state["swaps"], serde_json::json!({}));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!String::from_utf8_lossy(&initialized.stderr).contains("process_clients_initializing"));
    let repeated = invoke(directory.path(), &["init-state"]);
    assert!(!repeated.status.success());
    assert!(String::from_utf8_lossy(&repeated.stderr).contains("already exists"));
    assert_eq!(fs::read(&path).unwrap(), original);

    let swap_id = format!("0x{}", "00".repeat(32));
    assert!(
        invoke(directory.path(), &["status", &swap_id])
            .status
            .success()
    );
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn run_rejects_missing_or_lost_state_before_network_initialization() {
    let directory = fixture();
    let path = directory.path().join("state/solver-state.json");
    for after_initialization in [false, true] {
        if after_initialization {
            assert!(invoke(directory.path(), &["init-state"]).status.success());
            fs::remove_file(&path).unwrap();
        }
        let output = invoke(directory.path(), &["run"]);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("opening existing solver state"), "{stderr}");
        assert!(!stderr.contains("process_clients_initializing"), "{stderr}");
        assert!(
            !stderr.contains("wallet_reservation_reconciliation_started"),
            "{stderr}"
        );
        assert!(!path.exists());
    }
}
