//! The `log` section: level, destination, format and timestamps of what the process prints.
//!
//! The level and the destination sit behind reload handles, so a reload can change them.

use std::fs::OpenOptions;
use std::io::IsTerminal;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use ours_config::options::LogOptions;
use ours_json::{Member, Number, Value};
use tracing::field::{Field, Visit};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::{Layered, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry, reload};

type Output = Option<Box<dyn Layer<Registry> + Send + Sync>>;
type WithOutput = Layered<reload::Layer<Output, Registry>, Registry>;

/// A `log` section opened and checked, not yet in effect.
pub struct Prepared {
    options: LogOptions,
    level: LevelFilter,
    output: Output,
    stderr: bool,
}

/// Whether what is logged goes to stderr; otherwise a panic is told there as well.
static ON_STDERR: AtomicBool = AtomicBool::new(false);

const ISSUES: &str = "https://github.com/janeblower/ours/issues";

/// Logs a panic with the build and the place: under a supervisor that drops stderr, the log is
/// all there is. A panic outside a connection stops the process ([`ours_api::panic`]).
pub fn hook_panics() {
    std::panic::set_hook(Box::new(|info| {
        let isolated = ours_api::panic::isolated();
        ours_metrics::panicked();
        let payload = info.payload();
        let message = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        let place = info
            .location()
            .map(|location| format!("{}:{}", location.file(), location.line()))
            .unwrap_or_default();
        let thread = std::thread::current();
        let (ended, backtrace) = match isolated {
            // A connection's panic can be repeated by whoever sends it; its trace only on request.
            true => (
                "the connection is closed",
                std::backtrace::Backtrace::capture(),
            ),
            false => ("ours stops", std::backtrace::Backtrace::force_capture()),
        };
        let mut line = format!(
            "panic in thread '{}' at {place}: {message}; {ended}. This is a bug of {}: please report it at {ISSUES}",
            thread.name().unwrap_or("<unnamed>"),
            crate::cli::build()
        );
        match backtrace.status() {
            std::backtrace::BacktraceStatus::Captured => {
                line.push_str(&format!("\nbacktrace:\n{backtrace}"))
            }
            _ => line.push_str(" (RUST_BACKTRACE=1 adds the backtrace)"),
        }
        tracing::error!("{line}");
        if !ON_STDERR.load(Ordering::Relaxed) {
            eprintln!("ERROR {line}");
        }
        if !isolated {
            ours_api::panic::stop();
        }
    }));
}

/// The level `options` name.
pub fn level(options: &LogOptions) -> Result<LevelFilter, String> {
    match options.level.as_str() {
        "trace" => Ok(LevelFilter::TRACE),
        "debug" => Ok(LevelFilter::DEBUG),
        "" | "info" => Ok(LevelFilter::INFO),
        "warn" | "warning" => Ok(LevelFilter::WARN),
        "error" | "fatal" | "panic" => Ok(LevelFilter::ERROR),
        other => Err(format!(
            "log.level: unknown level `{other}`{}, expected one of: trace, debug, info, warn, error",
            ours_codec::suggest::did_you_mean(
                other,
                [
                    "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic"
                ]
            )
        )),
    }
}

/// Whether the log file could be opened, without creating it: its directory is there.
pub fn check_output(options: &LogOptions) -> Result<(), String> {
    json_format(options)?;
    match options.output.as_str() {
        _ if options.disabled => Ok(()),
        "" | "stderr" | "stdout" => Ok(()),
        path => {
            let directory = std::path::Path::new(path)
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            match directory.is_dir() {
                true => Ok(()),
                false => Err(format!(
                    "log.output: `{}` is not a directory",
                    directory.display()
                )),
            }
        }
    }
}

fn json_format(options: &LogOptions) -> Result<bool, String> {
    match options.format.as_str() {
        "" | "text" => Ok(false),
        "json" => Ok(true),
        other => Err(format!(
            "log.format: unknown format `{other}`, expected text or json"
        )),
    }
}

pub fn prepare(options: Option<&LogOptions>) -> Result<Prepared, String> {
    let options = options.cloned().unwrap_or_default();
    let json = json_format(&options)?;
    if options.disabled {
        return Ok(Prepared {
            options,
            level: LevelFilter::OFF,
            output: None,
            stderr: false,
        });
    }
    let level = level(&options)?;
    let to_stderr = matches!(options.output.as_str(), "" | "stderr");
    let timestamp = options
        .timestamp
        .unwrap_or(!(to_stderr && std::env::var_os("JOURNAL_STREAM").is_some()));
    let output = match options.output.as_str() {
        "" | "stderr" => output(
            json,
            timestamp,
            std::io::stderr().is_terminal(),
            std::io::stderr,
        ),
        "stdout" => output(
            json,
            timestamp,
            std::io::stdout().is_terminal(),
            std::io::stdout,
        ),
        path => {
            let file = OpenOptions::new()
                .create(true)
                .mode(0o600)
                .append(true)
                .open(path)
                .map_err(|error| format!("open log file {path}: {error}"))?;
            output(json, timestamp, false, Mutex::new(file))
        }
    };
    Ok(Prepared {
        options,
        level,
        output: Some(output.and_then(Events).boxed()),
        stderr: to_stderr,
    })
}

fn output<W>(
    json: bool,
    timestamp: bool,
    ansi: bool,
    writer: W,
) -> Box<dyn Layer<Registry> + Send + Sync>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let layer = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(ansi && !json)
        .with_writer(writer);
    if json {
        layer.event_format(JsonEvent { timestamp }).boxed()
    } else if timestamp {
        layer.boxed()
    } else {
        layer.without_time().boxed()
    }
}

struct JsonEvent {
    timestamp: bool,
}

impl<S, N> FormatEvent<S, N> for JsonEvent
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let metadata = event.metadata();
        let mut record = vec![Member::new(
            "level",
            Value::String(metadata.level().to_string()),
        )];
        if self.timestamp {
            let mut time = String::new();
            SystemTime.format_time(&mut Writer::new(&mut time))?;
            record.push(Member::new("timestamp", Value::String(time)));
        }
        let mut fields = JsonFields(Vec::new());
        event.record(&mut fields);
        record.push(Member::new("fields", Value::Object(fields.0)));
        let mut line = String::new();
        ours_json::write_compact(&mut line, &Value::Object(record));
        writeln!(writer, "{line}")
    }
}

struct JsonFields(Vec<Member>);

impl Visit for JsonFields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record_str(field, &format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0
            .push(Member::new(field.name(), Value::String(value.to_owned())));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.push(Member::new(field.name(), Value::Bool(value)));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.push(Member::new(
            field.name(),
            Value::Number(Number::from_literal(value.to_string())),
        ));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.push(Member::new(
            field.name(),
            Value::Number(Number::from_literal(value.to_string())),
        ));
    }
}

pub struct Logger {
    options: Mutex<LogOptions>,
    level: reload::Handle<LevelFilter, WithOutput>,
    output: reload::Handle<Output, Registry>,
}

pub fn init(prepared: Prepared) -> Logger {
    ON_STDERR.store(prepared.stderr, Ordering::Relaxed);
    let (output, output_handle) = reload::Layer::new(prepared.output);
    let (level, level_handle) = reload::Layer::new(prepared.level);
    tracing_subscriber::registry()
        .with(output)
        .with(level)
        .init();
    Logger {
        options: Mutex::new(prepared.options),
        level: level_handle,
        output: output_handle,
    }
}

/// What `check` prints of the components it builds: their warnings, on stderr.
pub fn init_check() {
    ON_STDERR.store(true, Ordering::Relaxed);
    tracing_subscriber::registry()
        .with(output(
            false,
            false,
            std::io::stderr().is_terminal(),
            std::io::stderr,
        ))
        .with(LevelFilter::WARN)
        .init();
}

impl Logger {
    pub fn apply(&self, prepared: Prepared) -> Result<(), String> {
        let mut options = self
            .options
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.apply_layers(prepared, &mut options)
    }

    /// Reopens the active file after rotation, independently of the config on disk.
    pub fn reopen(&self) -> Result<(), String> {
        let mut options = self
            .options
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if options.disabled || matches!(options.output.as_str(), "" | "stderr" | "stdout") {
            return Ok(());
        }
        let prepared = prepare(Some(&options))?;
        self.apply_layers(prepared, &mut options)
    }

    fn apply_layers(&self, prepared: Prepared, options: &mut LogOptions) -> Result<(), String> {
        self.output
            .reload(prepared.output)
            .map_err(|error| error.to_string())?;
        self.level
            .reload(prepared.level)
            .map_err(|error| error.to_string())?;
        ON_STDERR.store(prepared.stderr, Ordering::Relaxed);
        *options = prepared.options;
        Ok(())
    }
}

// Bounded in-memory event stream, enabled only by --dashboard.
static EVENTS: std::sync::OnceLock<
    Mutex<std::collections::VecDeque<(std::time::SystemTime, String, String)>>,
> = std::sync::OnceLock::new();
pub fn enable_events() {
    EVENTS.get_or_init(Mutex::default);
}
pub fn events() -> Vec<(std::time::SystemTime, String, String)> {
    let events = EVENTS
        .get()
        .map(|e| e.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default();
    events.into_iter().rev().collect()
}
struct Events;
impl<S: tracing::Subscriber> Layer<S> for Events {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let Some(events) = EVENTS.get() else { return };
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write;
                if self.0.len() < 2048 {
                    let _ = match field.name() {
                        "message" => write!(&mut self.0, "{value:?} "),
                        name => write!(&mut self.0, "{name}={value:?} "),
                    };
                }
            }
        }
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        fields.0.truncate(fields.0.floor_char_boundary(2048));
        let time = std::time::SystemTime::now();
        let mut events = events.lock().unwrap_or_else(|e| e.into_inner());
        if events.len() == 256 {
            events.pop_front();
        }
        events.push_back((
            time,
            event.metadata().level().to_string(),
            fields.0.trim_end().to_string(),
        ));
    }
}
