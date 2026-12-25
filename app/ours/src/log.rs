//! The `log` section: level, destination, format and timestamps of what the process prints.
//!
//! The level and the destination are swapped in place, so a reload can change them.

use ours_api::{lock, read, write};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{IsTerminal, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use ours_config::options::LogOptions;
use ours_json::{Member, Number, Value};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata};

/// A `log` section opened and checked, not yet in effect.
pub struct Prepared {
    options: LogOptions,
    level: LevelFilter,
    output: Option<Output>,
    stderr: bool,
}

/// Whether what is logged goes to stderr; otherwise a panic is told there as well.
static ON_STDERR: AtomicBool = AtomicBool::new(false);

const ISSUES: &str = "https://github.com/janeblower/ours/issues";

/// Writes the output of a command. Rust ignores SIGPIPE, so a reader that left early
/// (`ours schema | head -1`) is an error here: other tools end quietly then, and so does ours.
/// Any other failure to write is the command's failure.
pub fn out(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => output_failed("EPIPE"),
        Err(error) => Err(format!("write output: {error}")),
    }
}

#[expect(
    clippy::exit,
    reason = "the output is gone: with nothing left to write, the command is done"
)]
fn output_failed(error: &str) -> ! {
    if error == "EPIPE" || error.ends_with("(os error 32)") {
        std::process::exit(0);
    }
    eprintln!("FATAL write output: {error}");
    std::process::exit(1);
}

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
        // `println!` panics where a write of the output fails: the same end as through `out`.
        if let Some(error) = message.strip_prefix("failed printing to stdout: ") {
            output_failed(error);
        }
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
        let trace = match backtrace.status() {
            std::backtrace::BacktraceStatus::Captured => format!("backtrace:\n{backtrace}"),
            _ => {
                line.push_str(" (RUST_BACKTRACE=1 adds the backtrace)");
                String::new()
            }
        };
        tracing::error!("{line}");
        // A record is one line, so the trace goes a line at a time.
        for frame in trace.lines() {
            tracing::error!("{frame}");
        }
        if !isolated {
            flush(FLUSH);
        }
        if !ON_STDERR.load(Ordering::Relaxed) {
            eprintln!("ERROR {line}");
            if !trace.is_empty() {
                eprintln!("{trace}");
            }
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

/// Whether a log can be written as `options` say, without creating its file: its directory is
/// there.
pub fn check(options: &LogOptions) -> Result<(), String> {
    level(options)?;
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
    let journal = to_stderr && stderr_is_journal();
    let timestamp = options.timestamp.unwrap_or(!journal);
    let (sink, terminal) = match options.output.as_str() {
        "" | "stderr" => (Sink::Stderr, std::io::stderr().is_terminal()),
        "stdout" => (Sink::Stdout, std::io::stdout().is_terminal()),
        path => {
            let file = OpenOptions::new()
                .create(true)
                .mode(0o600)
                .append(true)
                .open(path)
                .map_err(|error| format!("open log file {path}: {error}"))?;
            (Sink::File(Mutex::new(file)), false)
        }
    };
    Ok(Prepared {
        options,
        level,
        output: Some(Output {
            json,
            timestamp,
            ansi: terminal && !json,
            events: true,
            journal,
            sink,
        }),
        stderr: to_stderr,
    })
}

/// Whether stderr is the systemd journal: `JOURNAL_STREAM` names its device and inode, and is
/// inherited by children whose stderr may be anything else.
fn stderr_is_journal() -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(stream) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    journal_stream_is(
        &stream.to_string_lossy(),
        std::fs::metadata("/proc/self/fd/2")
            .ok()
            .map(|meta| (meta.dev(), meta.ino())),
    )
}

/// Whether `JOURNAL_STREAM` (`<device>:<inode>`) names the file `stderr` is.
fn journal_stream_is(stream: &str, stderr: Option<(u64, u64)>) -> bool {
    let named = stream
        .split_once(':')
        .and_then(|(dev, ino)| Some((dev.parse().ok()?, ino.parse().ok()?)));
    named.is_some() && named == stderr
}

enum Sink {
    Stderr,
    Stdout,
    File(Mutex<File>),
}

struct Output {
    json: bool,
    timestamp: bool,
    ansi: bool,
    /// Whether the dashboard's event stream sees what is written.
    events: bool,
    /// Whether the sink is the systemd journal, which takes a line's priority from `<N>`.
    journal: bool,
    sink: Sink,
}

impl Output {
    fn line(&self, event: &Event<'_>) -> String {
        let mut line = String::new();
        if self.journal {
            // sd-daemon's priority prefix, which journald takes off the line.
            line.push_str(match *event.metadata().level() {
                Level::ERROR => "<3>",
                Level::WARN => "<4>",
                Level::INFO => "<6>",
                Level::DEBUG | Level::TRACE => "<7>",
            });
        }
        if self.json {
            json_line(&mut line, event, self.timestamp);
        } else {
            self.text_line(&mut line, event);
        }
        line
    }

    fn write(&self, line: &str) -> std::io::Result<()> {
        match &self.sink {
            Sink::Stderr => std::io::stderr().lock().write_all(line.as_bytes()),
            Sink::Stdout => std::io::stdout().lock().write_all(line.as_bytes()),
            Sink::File(file) => lock(file).write_all(line.as_bytes()),
        }
    }

    /// The layout of tracing-subscriber's `fmt` without targets, which scenarios and log readers
    /// already match: `TIME LEVEL message key=value`.
    fn text_line(&self, line: &mut String, event: &Event<'_>) {
        if self.timestamp {
            match self.ansi {
                true => line.push_str(&format!("\x1b[2m{} \x1b[0m", Timestamp::now())),
                false => line.push_str(&format!("{} ", Timestamp::now())),
            }
        }
        let level = event.metadata().level();
        match self.ansi {
            true => {
                let color = match *level {
                    Level::TRACE => 35,
                    Level::DEBUG => 34,
                    Level::INFO => 32,
                    Level::WARN => 33,
                    Level::ERROR => 31,
                };
                line.push_str(&format!("\x1b[{color}m{:>5}\x1b[0m ", level.as_str()));
            }
            false => line.push_str(&format!("{:>5} ", level.as_str())),
        }
        event.record(&mut TextFields {
            line,
            ansi: self.ansi,
            empty: true,
        });
        line.push('\n');
    }
}

struct TextFields<'a> {
    line: &'a mut String,
    ansi: bool,
    empty: bool,
}

impl Visit for TextFields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        if name.starts_with("log.") {
            return;
        }
        if !std::mem::take(&mut self.empty) {
            self.line.push(' ');
        }
        let _ = match (name, self.ansi) {
            ("message", _) => Ok(()),
            (name, true) => write!(
                self.line,
                "\x1b[3m{}\x1b[0m\x1b[2m=\x1b[0m",
                name.trim_start_matches("r#")
            ),
            (name, false) => write!(self.line, "{}=", name.trim_start_matches("r#")),
        };
        let _ = write!(Escaped(self.line), "{value:?}");
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.record_debug(field, &format_args!("{value}")),
            _ => self.record_debug(field, &value),
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_debug(field, &format_args!("{value}"));
    }
}

/// Writes control characters escaped: a value from the network must not end the line, start a
/// forged one, drive the terminal of whoever reads the log or, with a bidi override, show a
/// name reversed.
struct Escaped<'a>(&'a mut String);

impl std::fmt::Write for Escaped<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        for c in text.chars() {
            let bidi = matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            match (c.is_control() && c != '\t') || bidi {
                true => self.0.extend(c.escape_default()),
                false => self.0.push(c),
            }
        }
        Ok(())
    }
}

fn json_line(line: &mut String, event: &Event<'_>, timestamp: bool) {
    let mut record = vec![Member::new(
        "level",
        Value::String(event.metadata().level().to_string()),
    )];
    if timestamp {
        record.push(Member::new(
            "timestamp",
            Value::String(Timestamp::now().to_string()),
        ));
    }
    let mut fields = JsonFields(Vec::new());
    event.record(&mut fields);
    let message = fields
        .0
        .iter()
        .find_map(|member| match &member.value.value {
            Value::String(text) if member.key == "message" => Some(text.as_str()),
            _ => None,
        });
    let (id, component) = message.map_or((None, None), connection_of);
    if let Some(id) = id {
        record.push(Member::new(
            "id",
            Value::Number(Number::from_literal(id.to_string())),
        ));
    }
    if let Some(component) = component {
        record.push(Member::new(
            "component",
            Value::String(component.to_string()),
        ));
    }
    record.push(Member::new("fields", Value::Object(fields.0)));
    ours_json::write_compact(line, &Value::Object(record));
    line.push('\n');
}

/// The connection id and the component a line is about, as its message begins:
/// `[42] outbound/direct[direct]: …`. A collector filters JSON by them without parsing text.
fn connection_of(message: &str) -> (Option<u64>, Option<&str>) {
    let (id, rest) = match message
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("] "))
        .and_then(|(id, rest)| Some((id.parse().ok()?, rest)))
    {
        Some((id, rest)) => (Some(id), rest),
        None => (None, message),
    };
    let component = rest.split_once(": ").map(|(head, _)| head).filter(|head| {
        head.split_once('/').is_some_and(|(kind, name)| {
            !kind.is_empty()
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                && name.ends_with(']')
                && name.contains('[')
        })
    });
    (id, component)
}

/// RFC 3339 in UTC with microseconds, as tracing-subscriber's `SystemTime` writes it.
struct Timestamp(std::time::Duration);

impl Timestamp {
    #[expect(
        clippy::disallowed_methods,
        reason = "log lines carry the host's wall time"
    )]
    fn now() -> Timestamp {
        Timestamp(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
        )
    }
}

impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let seconds = self.0.as_secs();
        let (year, month, day) = ours_clock::civil_from_days((seconds / 86_400) as i64);
        let time = seconds % 86_400;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
            time / 3600,
            time / 60 % 60,
            time % 60,
            self.0.subsec_micros()
        )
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

    fn record_f64(&mut self, field: &Field, value: f64) {
        // JSON has no NaN or infinity: those stay strings.
        let value = match value.is_finite() {
            true => Value::Number(Number::from_literal(value.to_string())),
            false => Value::String(value.to_string()),
        };
        self.0.push(Member::new(field.name(), value));
    }
}

/// The level, as `LevelFilter` orders them: 0 is off, 5 is trace.
static LEVEL: AtomicUsize = AtomicUsize::new(0);
static OUTPUT: RwLock<Option<Arc<Output>>> = RwLock::new(None);

fn index(level: LevelFilter) -> usize {
    match level.into_level() {
        None => 0,
        Some(Level::ERROR) => 1,
        Some(Level::WARN) => 2,
        Some(Level::INFO) => 3,
        Some(Level::DEBUG) => 4,
        Some(Level::TRACE) => 5,
    }
}

fn current() -> LevelFilter {
    [
        LevelFilter::OFF,
        LevelFilter::ERROR,
        LevelFilter::WARN,
        LevelFilter::INFO,
        LevelFilter::DEBUG,
        LevelFilter::TRACE,
    ][LEVEL.load(Ordering::Relaxed)]
}

fn set(level: LevelFilter, output: Option<Output>) {
    *write(&OUTPUT) = output.map(Arc::new);
    LEVEL.store(index(level), Ordering::Relaxed);
    tracing::callsite::rebuild_interest_cache();
}

/// The process's subscriber: no spans are kept, as nothing in the log names them.
struct Subscriber;

impl tracing::Subscriber for Subscriber {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        match self.enabled(metadata) {
            true => Interest::always(),
            false => Interest::never(),
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= current()
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(current())
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let output = read(&OUTPUT).clone();
        if let Some(output) = output {
            let line = output.line(event);
            let events = output.events;
            enqueue(Queued::Line(output, line));
            if events {
                record_event(event);
            }
        }
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// How many lines may wait for the writer thread.
const QUEUED: usize = 4096;
/// How long an exit waits for the lines logged before it.
pub const FLUSH: Duration = Duration::from_secs(1);

enum Queued {
    Line(Arc<Output>, String),
    Flush(std::sync::mpsc::Sender<()>),
}

/// Lines go to the sink from a thread of their own: a sink that stops reading (a full pipe to a
/// stalled logd, `| less`) then costs lines, not the shards that log them or the stop.
static QUEUE: OnceLock<SyncSender<Queued>> = OnceLock::new();
/// Lines dropped on a full queue since the writer last said so.
static DROPPED: AtomicUsize = AtomicUsize::new(0);

fn enqueue(queued: Queued) {
    let queue = QUEUE.get_or_init(|| {
        let (queue, queued) = std::sync::mpsc::sync_channel(QUEUED);
        std::thread::Builder::new()
            .name("log".to_string())
            .spawn(move || write_queued(queued))
            .expect("the log writer thread starts");
        queue
    });
    if let Err(TrySendError::Full(_)) = queue.try_send(queued) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

fn write_queued(queued: Receiver<Queued>) {
    let mut failing = Failing::default();
    for queued in queued {
        match queued {
            Queued::Line(output, line) => failing.wrote(&output, output.write(&line)),
            Queued::Flush(done) => {
                let _ = done.send(());
            }
        }
        let dropped = DROPPED.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            ours_metrics::log_lost(dropped as u64);
            tracing::warn!("{dropped} log lines dropped: the log output does not keep up");
        }
    }
}

/// Lines the output refused (a full disk, a quota, a file system turned read-only), which the log
/// itself cannot tell of: stderr is told when it starts and at most once a minute, the log once
/// the output takes lines again.
#[derive(Default)]
struct Failing {
    lost: u64,
    told: Option<Instant>,
}

impl Failing {
    const EVERY: Duration = Duration::from_secs(60);

    fn wrote(&mut self, output: &Output, written: std::io::Result<()>) {
        match written {
            Ok(()) if self.lost > 0 => {
                tracing::warn!(
                    "{} log lines were lost: the log output refused them",
                    self.lost
                );
                *self = Self::default();
            }
            Ok(()) => {}
            Err(error) => {
                self.lost += 1;
                ours_metrics::log_lost(1);
                if !matches!(output.sink, Sink::Stderr)
                    && self.told.is_none_or(|told| told.elapsed() >= Self::EVERY)
                {
                    self.told = Some(Instant::now());
                    let _ = writeln!(
                        std::io::stderr(),
                        "log: write: {error}; {} lines lost so far",
                        self.lost
                    );
                }
            }
        }
    }
}

/// Waits up to `limit` for the lines logged so far to be written.
pub fn flush(limit: Duration) {
    if QUEUE.get().is_none() {
        return;
    }
    let deadline = Instant::now() + limit;
    let (done, written) = std::sync::mpsc::channel();
    let mut flush = Queued::Flush(done);
    loop {
        match QUEUE.get().map(|queue| queue.try_send(flush)) {
            Some(Err(TrySendError::Full(back))) if Instant::now() < deadline => {
                flush = back;
                std::thread::sleep(Duration::from_millis(10));
            }
            Some(Ok(())) => break,
            _ => return,
        }
    }
    let _ = written.recv_timeout(deadline.saturating_duration_since(Instant::now()));
}

fn install(level: LevelFilter, output: Option<Output>) {
    set(level, output);
    tracing::subscriber::set_global_default(Subscriber)
        .expect("the log is set up once per process");
}

pub struct Logger {
    options: Mutex<LogOptions>,
}

pub fn init(prepared: Prepared) -> Logger {
    ON_STDERR.store(prepared.stderr, Ordering::Relaxed);
    install(prepared.level, prepared.output);
    Logger {
        options: Mutex::new(prepared.options),
    }
}

/// What `check` prints of the components it builds: their warnings, on stderr.
pub fn init_check() {
    ON_STDERR.store(true, Ordering::Relaxed);
    install(
        LevelFilter::WARN,
        Some(Output {
            json: false,
            timestamp: false,
            ansi: std::io::stderr().is_terminal(),
            events: false,
            journal: false,
            sink: Sink::Stderr,
        }),
    );
}

impl Logger {
    pub fn apply(&self, prepared: Prepared) {
        let mut options = lock(&self.options);
        apply_layers(prepared, &mut options);
    }

    /// Reopens the active file after rotation, independently of the config on disk.
    pub fn reopen(&self) -> Result<(), String> {
        let mut options = lock(&self.options);
        if options.disabled || matches!(options.output.as_str(), "" | "stderr" | "stdout") {
            return Ok(());
        }
        let prepared = prepare(Some(&options))?;
        apply_layers(prepared, &mut options);
        Ok(())
    }
}

fn apply_layers(prepared: Prepared, options: &mut LogOptions) {
    set(prepared.level, prepared.output);
    ON_STDERR.store(prepared.stderr, Ordering::Relaxed);
    *options = prepared.options;
}

// Bounded in-memory event stream, enabled only by --dashboard.
#[derive(Default)]
struct Events {
    recent: VecDeque<ui::Event>,
    /// The warnings and errors `recent` no longer holds.
    alarms: VecDeque<ui::Event>,
    /// How many events there were.
    seen: u64,
}

impl Events {
    const KEPT: usize = 256;

    fn push(&mut self, time: std::time::SystemTime, level: Level, message: String) {
        if self.recent.len() == Self::KEPT
            && let Some(old) = self.recent.pop_front()
            && matches!(old.level.as_str(), "WARN" | "ERROR")
        {
            if self.alarms.len() == Self::KEPT {
                self.alarms.pop_front();
            }
            self.alarms.push_back(old);
        }
        self.seen += 1;
        self.recent.push_back(ui::Event {
            id: self.seen,
            time,
            level: level.to_string(),
            message,
        });
    }

    fn newest_first(&self) -> Vec<ui::Event> {
        let events = self.alarms.iter().chain(&self.recent);
        events.rev().cloned().collect()
    }
}

static EVENTS: OnceLock<Mutex<Events>> = OnceLock::new();
pub fn enable_events() {
    EVENTS.get_or_init(Mutex::default);
}
pub fn events() -> Vec<ui::Event> {
    EVENTS
        .get()
        .map(|events| lock(events).newest_first())
        .unwrap_or_default()
}
#[expect(
    clippy::disallowed_methods,
    reason = "log lines carry the host's wall time"
)]
fn record_event(event: &Event<'_>) {
    let Some(events) = EVENTS.get() else { return };
    struct Fields(String);
    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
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
    if fields.0.len() > 2048 {
        fields.0.truncate(fields.0.floor_char_boundary(2048));
        fields.0.push_str("… (cut)");
    }
    let time = std::time::SystemTime::now();
    let message = fields.0.trim_end().to_string();
    lock(events).push(time, *event.metadata().level(), message);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests that set the logger, which is one for the process.
    static LOGGER: Mutex<()> = Mutex::new(());

    #[test]
    fn warnings_and_errors_outlive_the_rest_of_the_events() {
        let mut events = Events::default();
        let mut log = |level, message: String| {
            events.push(std::time::UNIX_EPOCH, level, message);
        };
        log(Level::ERROR, "first".into());
        log(Level::WARN, "second".into());
        for n in 0..300 {
            log(Level::INFO, format!("line {n}"));
        }
        log(Level::ERROR, "last".into());
        let shown = events.newest_first();
        assert_eq!(shown.len(), Events::KEPT + 2);
        assert_eq!(shown[0].message, "last");
        let oldest: Vec<_> = shown[Events::KEPT..]
            .iter()
            .map(|event| (event.id, event.message.as_str()))
            .collect();
        assert_eq!(oldest, [(2, "second"), (1, "first")]);
        assert!(shown.windows(2).all(|pair| pair[0].id > pair[1].id));
        for _ in 0..1000 {
            events.push(std::time::UNIX_EPOCH, Level::WARN, String::new());
        }
        assert_eq!(events.newest_first().len(), 2 * Events::KEPT);
    }

    #[test]
    fn control_characters_stay_inside_their_line() {
        let _logger = lock(&LOGGER);
        let path = std::env::temp_dir().join(format!("ours-log-escape-{}", std::process::id()));
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        set(
            LevelFilter::INFO,
            Some(Output {
                json: false,
                timestamp: false,
                ansi: false,
                events: false,
                journal: false,
                sink: Sink::File(Mutex::new(file)),
            }),
        );
        tracing::subscriber::with_default(Subscriber, || {
            let user = "eve\nINFO [1] forged\x1b[2K\u{9b}\u{202e}";
            tracing::info!("[{user}] x");
            tracing::info!(peer = format_args!("{user}"), "y\tz");
        });
        flush(Duration::from_secs(5));
        set(LevelFilter::OFF, None);
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            written,
            " INFO [eve\\nINFO [1] forged\\u{1b}[2K\\u{9b}\\u{202e}] x\n \
             INFO y\tz peer=eve\\nINFO [1] forged\\u{1b}[2K\\u{9b}\\u{202e}\n"
        );
    }

    #[test]
    fn a_sink_that_stops_reading_costs_lines_not_the_logger() {
        let _logger = lock(&LOGGER);
        let (reader, writer) = std::io::pipe().unwrap();
        set(
            LevelFilter::INFO,
            Some(Output {
                json: false,
                timestamp: false,
                ansi: false,
                events: false,
                journal: false,
                sink: Sink::File(Mutex::new(File::from(std::os::fd::OwnedFd::from(writer)))),
            }),
        );
        let (done, logged) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            tracing::subscriber::with_default(Subscriber, || {
                let long = "x".repeat(1024);
                for n in 0..2 * QUEUED {
                    tracing::info!("{n} {long}");
                }
            });
            let _ = done.send(());
        });
        let returned = logged.recv_timeout(Duration::from_secs(10));
        drop(reader);
        flush(Duration::from_secs(10));
        // The pipe refused what was left; a line that is taken has the writer tell of that, here
        // rather than in the output of the next test.
        set(
            LevelFilter::INFO,
            Some(Output {
                json: false,
                timestamp: false,
                ansi: false,
                events: false,
                journal: false,
                sink: Sink::File(Mutex::new(File::create("/dev/null").unwrap())),
            }),
        );
        tracing::subscriber::with_default(Subscriber, || tracing::info!("taken"));
        flush(Duration::from_secs(10));
        flush(Duration::from_secs(10));
        set(LevelFilter::OFF, None);
        assert!(
            returned.is_ok(),
            "logging {} lines blocked on a pipe nobody reads",
            2 * QUEUED
        );
    }

    #[test]
    fn the_journal_is_the_stream_journal_stream_names() {
        assert!(journal_stream_is("8:12345", Some((8, 12345))));
        assert!(
            !journal_stream_is("8:12345", Some((8, 999))),
            "inherited by a child writing elsewhere"
        );
        assert!(!journal_stream_is("8:12345", None));
        assert!(!journal_stream_is("junk", Some((8, 12345))));
    }

    #[test]
    fn the_journal_gets_the_priority_of_each_line() {
        let _logger = lock(&LOGGER);
        let path = std::env::temp_dir().join(format!("ours-log-journal-{}", std::process::id()));
        set(
            LevelFilter::INFO,
            Some(Output {
                json: false,
                timestamp: false,
                ansi: false,
                events: false,
                journal: true,
                sink: Sink::File(Mutex::new(File::create(&path).unwrap())),
            }),
        );
        tracing::subscriber::with_default(Subscriber, || {
            tracing::error!("e");
            tracing::warn!("w");
            tracing::info!("i");
        });
        flush(Duration::from_secs(5));
        set(LevelFilter::OFF, None);
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(written, "<3>ERROR e\n<4> WARN w\n<6> INFO i\n");
    }

    #[test]
    fn lines_an_output_refused_are_counted_and_told_of() {
        let _logger = lock(&LOGGER);
        let output = |file: File| Output {
            json: false,
            timestamp: false,
            ansi: false,
            events: false,
            journal: false,
            sink: Sink::File(Mutex::new(file)),
        };
        let lost = || {
            ours_metrics::render(0)
                .lines()
                .find_map(|line| line.strip_prefix("ours_log_lost_total "))
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap()
        };
        // The writer tells of the loss from its own thread, through the process' subscriber.
        let _ = tracing::subscriber::set_global_default(Subscriber);
        let before = lost();
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        set(LevelFilter::INFO, Some(output(full)));
        tracing::subscriber::with_default(Subscriber, || {
            tracing::info!("one");
            tracing::info!("two");
        });
        flush(Duration::from_secs(5));
        assert_eq!(lost() - before, 2, "lines /dev/full refused");
        let path = std::env::temp_dir().join(format!("ours-log-lost-{}", std::process::id()));
        set(
            LevelFilter::INFO,
            Some(output(File::create(&path).unwrap())),
        );
        tracing::subscriber::with_default(Subscriber, || tracing::info!("three"));
        flush(Duration::from_secs(5));
        tracing::subscriber::with_default(Subscriber, || tracing::info!("four"));
        flush(Duration::from_secs(5));
        set(LevelFilter::OFF, None);
        let written = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            written.contains("2 log lines were lost: the log output refused them"),
            "{written}"
        );
    }

    #[test]
    fn json_lines_name_the_connection_and_component_apart() {
        assert_eq!(
            connection_of("[42] outbound/direct[direct]: outbound connection to a:1"),
            (Some(42), Some("outbound/direct[direct]"))
        );
        assert_eq!(
            connection_of("inbound/socks[a[b]]: process connection from x"),
            (None, Some("inbound/socks[a[b]]"))
        );
        assert_eq!(connection_of("[7] rejected by rule[2]"), (Some(7), None));
        assert_eq!(
            connection_of("ours started (0.02s, 4 threads)"),
            (None, None)
        );
        assert_eq!(connection_of("reload: 3: bad: thing"), (None, None));
    }

    #[test]
    fn a_timestamp_is_rfc3339_in_utc_with_microseconds() {
        let time = Timestamp(std::time::Duration::new(1_764_579_947, 123_456_789));
        assert_eq!(time.to_string(), "2025-12-01T09:05:47.123456Z");
        assert_eq!(
            Timestamp(std::time::Duration::ZERO).to_string(),
            "1970-01-01T00:00:00.000000Z"
        );
        assert_eq!(
            Timestamp(std::time::Duration::from_secs(951_782_400)).to_string(),
            "2000-02-29T00:00:00.000000Z"
        );
    }
}
