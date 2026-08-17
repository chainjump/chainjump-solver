//! Structured process logging with synchronous, owner-only append-mode output.

use std::{
    backtrace::Backtrace,
    fs::{self, File, OpenOptions},
    io, panic,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context as _, Result, ensure};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{
    filter::Targets, fmt::MakeWriter, layer::SubscriberExt as _, util::SubscriberInitExt as _,
};

use crate::{
    Config,
    config::{LogFormat, LogLevel, LoggingConfig},
};

/// Logging is initialized once near process startup. An atomic keeps the
/// diagnostic renderers usable without threading configuration through every
/// funds-recovery error path, while defaulting safely to the documented raw
/// diagnostic behavior before initialization.
static REDACT_URLS: AtomicBool = AtomicBool::new(false);

/// Install the one global solver subscriber and a panic hook which records a
/// structured crash event before Rust's normal panic report.
pub fn init(config: &Config, config_path: &Path) -> Result<()> {
    ensure_distinct_operational_path(config, config_path)?;
    let logging = &config.logging;
    let writer = SynchronousWriter::new(logging)?;
    let level = level_filter(logging.level);
    let targets = Targets::new()
        .with_default(LevelFilter::WARN)
        .with_target("chainjump_solver", level)
        .with_target("chainjump_solver_sp1", level)
        .with_target("chainjump_prover", level);

    let registry = tracing_subscriber::registry().with(targets);
    match logging.format {
        LogFormat::Json => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(true)
                    .with_span_list(true)
                    .with_target(true)
                    .with_file(true)
                    .with_line_number(true)
                    .with_thread_ids(true)
                    .with_thread_names(true)
                    .with_ansi(false)
                    .with_writer(writer),
            )
            .try_init(),
        LogFormat::Compact => registry
            .with(
                tracing_subscriber::fmt::layer()
                    .compact()
                    .with_target(true)
                    .with_file(true)
                    .with_line_number(true)
                    .with_thread_ids(true)
                    .with_thread_names(true)
                    .with_ansi(false)
                    .with_writer(writer),
            )
            .try_init(),
    }
    .map_err(|error| anyhow::anyhow!("installing global logging subscriber: {error}"))?;

    REDACT_URLS.store(logging.redact_urls, Ordering::SeqCst);
    install_panic_hook();
    Ok(())
}

/// Render a complete error chain according to the configured URL policy.
pub fn render_error(error: &anyhow::Error) -> String {
    redact_text(&format!("{error:#}"))
}

/// Apply the configured URL policy to arbitrary diagnostic text.
pub fn redact_text(value: &str) -> String {
    render_text(value, REDACT_URLS.load(Ordering::SeqCst))
}

fn render_text(value: &str, redact_urls: bool) -> String {
    if !redact_urls {
        return value.to_owned();
    }

    let mut redacted = String::with_capacity(value.len());
    let mut offset = 0usize;
    loop {
        let remaining = &value[offset..];
        let start = find_url_start(remaining);
        let Some(start) = start else {
            redacted.push_str(remaining);
            break;
        };
        let start = offset + start;
        redacted.push_str(&value[offset..start]);
        let tail = &value[start..];
        let end = tail
            .char_indices()
            .find_map(|(index, character)| {
                (index != 0
                    && (character.is_whitespace()
                        || matches!(character, '"' | '\'' | '`' | '<' | '>' | ')' | ']' | '}')))
                .then_some(index)
            })
            .unwrap_or(tail.len());
        redacted.push_str("[redacted URL]");
        offset = start + end;
    }
    redacted
}

fn find_url_start(value: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(found) = value[offset..].find("http") {
        let found = offset + found;
        let candidate = &value[found..];
        if candidate.starts_with("http://") || candidate.starts_with("https://") {
            return Some(found);
        }
        offset = found + "http".len();
    }
    None
}

/// Preserve an entire accepted RPC response as diagnostic text. JSON and
/// ordinary HTTP errors are UTF-8; malformed binary responses are rendered as
/// complete hexadecimal bytes instead of being lossily decoded.
pub(crate) fn render_rpc_response_body(body: &[u8]) -> String {
    match std::str::from_utf8(body) {
        Ok(text) => text.to_owned(),
        Err(error) => format!(
            "[non-UTF-8 RPC response; first invalid byte at offset {}] 0x{}",
            error.valid_up_to(),
            hex::encode(body)
        ),
    }
}

fn ensure_distinct_operational_path(config: &Config, config_path: &Path) -> Result<()> {
    let Some(log_path) = config.logging.file.as_deref() else {
        return Ok(());
    };
    let log_path = resolve_path(log_path)?;
    let mut protected = vec![
        (config_path, "configuration file"),
        (&config.storage.state_file, "solver state file"),
        (&config.ethereum.signer_key_file, "Ethereum signer key file"),
        (&config.proof.requester_key_file, "SP1 requester key file"),
        (&config.proof.elf_path, "reviewed SP1 guest ELF"),
    ];
    if let Some(password_file) = config.monero.wallet_rpc_password_file.as_deref() {
        protected.push((password_file, "wallet RPC password file"));
    }
    for (path, description) in protected {
        let protected_path = resolve_path(path)?;
        ensure!(
            log_path != protected_path && !same_existing_file(&log_path, &protected_path),
            "logging file must differ from the {description}"
        );
    }
    Ok(())
}

fn same_existing_file(left: &Path, right: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let (Ok(left), Ok(right)) = (fs::metadata(left), fs::metadata(right)) else {
            return false;
        };
        left.dev() == right.dev() && left.ino() == right.ino()
    }
    #[cfg(not(unix))]
    false
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let parent = parent_directory(path);
    let parent = if let Ok(canonical) = fs::canonicalize(&parent) {
        canonical
    } else if parent.is_absolute() {
        parent
    } else {
        std::env::current_dir()
            .context("resolving current directory for logging path validation")?
            .join(parent)
    };
    let file_name = path
        .file_name()
        .context("operational path must name a file")?;
    Ok(normalize_path(&parent.join(file_name)))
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

const fn level_filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

fn install_panic_hook() {
    let previous = panic::take_hook();
    panic::set_hook(Box::new(move |panic_info| {
        let (file, line, column) = panic_info.location().map_or(("unknown", 0, 0), |location| {
            (location.file(), location.line(), location.column())
        });
        let message = panic_info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| {
                panic_info
                    .payload()
                    .downcast_ref::<String>()
                    .map(String::as_str)
            })
            .unwrap_or("non-string panic payload");
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        let backtrace = Backtrace::force_capture();
        tracing::error!(
            target: "chainjump_solver::panic",
            event = "process_panic",
            panic.file = file,
            panic.line = line,
            panic.column = column,
            panic.message = redact_text(message),
            panic.thread = thread_name,
            panic.backtrace = %backtrace,
            "solver process panicked"
        );
        previous(panic_info);
    }));
}

#[derive(Clone)]
struct SynchronousWriter {
    sink: Arc<Mutex<LogSink>>,
}

impl SynchronousWriter {
    fn new(config: &LoggingConfig) -> Result<Self> {
        let file = config.file.as_deref().map(open_log_file).transpose()?;
        ensure!(
            config.stderr || file.is_some(),
            "logging must enable stderr, a file, or both"
        );
        Ok(Self {
            sink: Arc::new(Mutex::new(LogSink {
                stderr: config.stderr.then(io::stderr),
                file,
            })),
        })
    }
}

impl<'writer> MakeWriter<'writer> for SynchronousWriter {
    type Writer = LockedWriter<'writer>;

    fn make_writer(&'writer self) -> Self::Writer {
        let sink = self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        LockedWriter { sink }
    }
}

struct LockedWriter<'writer> {
    sink: MutexGuard<'writer, LogSink>,
}

impl io::Write for LockedWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let mut first_error = None;
        if let Some(stderr) = &mut self.sink.stderr
            && let Err(error) = stderr.write_all(buffer)
        {
            first_error = Some(error);
        }
        if let Some(file) = &mut self.sink.file
            && let Err(error) = file.write_all(buffer)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
        first_error.map_or(Ok(buffer.len()), Err)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut first_error = None;
        if let Some(stderr) = &mut self.sink.stderr
            && let Err(error) = stderr.flush()
        {
            first_error = Some(error);
        }
        if let Some(file) = &mut self.sink.file
            && let Err(error) = file.flush()
            && first_error.is_none()
        {
            first_error = Some(error);
        }
        first_error.map_or(Ok(()), Err)
    }
}

struct LogSink {
    stderr: Option<io::Stderr>,
    file: Option<File>,
}

fn open_log_file(path: &Path) -> Result<File> {
    let parent = parent_directory(path);
    let parent_link_metadata = fs::symlink_metadata(&parent)
        .with_context(|| format!("reading log directory metadata {}", parent.display()))?;
    ensure!(
        !parent_link_metadata.file_type().is_symlink(),
        "log directory must not be a symlink: {}",
        parent.display()
    );
    let parent_metadata = fs::metadata(&parent)
        .with_context(|| format!("reading log directory {}", parent.display()))?;
    ensure!(
        parent_metadata.is_dir(),
        "log file parent is not a directory: {}",
        parent.display()
    );

    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink(),
                "log file must not be a symlink: {}",
                path.display()
            );
            ensure!(
                metadata.is_file(),
                "log path is not a regular file: {}",
                path.display()
            );
            ensure_private_permissions(path, &metadata)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting log file {}", path.display()));
        }
    }

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .with_context(|| format!("opening append-mode log file {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("reading opened log file metadata {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "opened log path is not a regular file: {}",
        path.display()
    );
    ensure_private_permissions(path, &metadata)?;
    Ok(file)
}

fn ensure_private_permissions(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "log file must not be accessible by group or others: {}",
            path.display()
        );
    }
    Ok(())
}

fn parent_directory(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::{
        ensure_distinct_operational_path, open_log_file, render_rpc_response_body, render_text,
    };
    use crate::{
        Config,
        config::{LogFormat, LogLevel, LoggingConfig},
    };
    use std::{fs, io::Write as _, os::unix::fs::PermissionsExt as _, path::PathBuf};

    #[test]
    fn defaults_are_detailed_and_machine_readable() {
        let config = LoggingConfig::default();
        assert_eq!(config.level, LogLevel::Debug);
        assert_eq!(config.format, LogFormat::Json);
        assert!(!config.redact_urls);
        assert!(config.stderr);
        assert!(config.file.is_none());
    }

    #[test]
    fn log_file_is_private_and_appended() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("solver.log");
        open_log_file(&path).unwrap().write_all(b"first\n").unwrap();
        open_log_file(&path)
            .unwrap()
            .write_all(b"second\n")
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first\nsecond\n");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn rejects_public_or_symlinked_log_files() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("public.log");
        fs::write(&public, b"").unwrap();
        fs::set_permissions(&public, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_log_file(&public).is_err());

        let target = directory.path().join("target.log");
        fs::write(&target, b"").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.path().join("link.log");
        std::os::unix::fs::symlink(target, &link).unwrap();
        assert!(open_log_file(&link).is_err());
    }

    #[test]
    fn rejects_log_path_aliasing_the_loaded_configuration() {
        let mut config: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        config.logging.file = Some(PathBuf::from("config/./example.toml"));
        assert!(
            ensure_distinct_operational_path(&config, std::path::Path::new("config/example.toml"))
                .is_err()
        );

        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("solver.toml");
        let hard_link = directory.path().join("solver.log");
        fs::write(&config_path, b"configuration").unwrap();
        fs::hard_link(&config_path, &hard_link).unwrap();
        config.logging.file = Some(hard_link);
        assert!(ensure_distinct_operational_path(&config, &config_path).is_err());
    }

    #[test]
    fn url_redaction_policy_preserves_or_redacts_complete_urls() {
        let input = "request failed: provider https://example.invalid/account/key?token=secret failed; fallback http://127.0.0.1:8545/path";
        assert_eq!(render_text(input, false), input);
        assert_eq!(
            render_text(input, true),
            "request failed: provider [redacted URL] failed; fallback [redacted URL]"
        );
    }

    #[test]
    fn densely_repeated_urls_are_redacted_in_one_linear_pass() {
        const URL_COUNT: usize = 100_000;
        let input = "http://x ".repeat(URL_COUNT);
        let expected = "[redacted URL] ".repeat(URL_COUNT);
        assert_eq!(render_text(&input, true), expected);
    }

    #[test]
    fn rpc_response_body_preserves_every_utf8_and_binary_byte() {
        let long_text = format!("{}tail-after-16-kib", "diagnostic context ".repeat(1_024));
        assert!(long_text.len() > 16 * 1_024);
        assert_eq!(render_rpc_response_body(long_text.as_bytes()), long_text);

        let binary = [b'o', b'k', 0xff, 0x00, 0x80];
        let rendered = render_rpc_response_body(&binary);
        assert!(rendered.contains("first invalid byte at offset 2"));
        assert!(rendered.ends_with("0x6f6bff0080"));
    }
}
