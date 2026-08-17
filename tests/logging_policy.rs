use std::path::Path;

use chainjump_solver::{Config, logging};

#[test]
fn configured_url_redaction_controls_the_process_renderer() {
    let input = "provider https://example.invalid/account?token=secret failed";
    assert_eq!(logging::redact_text(input), input);

    let mut config: Config =
        toml::from_str(include_str!("../config/example.toml")).expect("example config parses");
    config.logging.file = None;
    config.logging.redact_urls = true;
    logging::init(&config, Path::new("config/example.toml")).unwrap();

    assert_eq!(
        logging::redact_text(input),
        "provider [redacted URL] failed"
    );
}
