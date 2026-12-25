//! Traffic by client and by outbound, by the hour for a day and by the day for a month. It is
//! gathered from what the monitor counts once a minute, away from the connections, and kept in the
//! cache directory across restarts. Days are UTC.
use crate::api::{array, host_now, number, obj, text, unix_ms};
use crate::people::People;
use ours_api::config::Config;
use ours_api::{Metadata, lock};
use ours_config::options::CacheFileOptions;
use ours_journal::{Decoder, Encoder, saved};
use ours_json::{Member, Value};
use ours_tracker::observe::Monitor;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;
const HOURS: usize = 24;
const DAYS: usize = 30;
/// How many names a column tells apart; the traffic of the rest goes under an empty one.
const NAMES: usize = 64;
const LARGEST: usize = 256 * 1024;
const MAGIC: [u8; 4] = *b"SBCT";
const GATHER: Duration = Duration::from_secs(60);
/// How often the file is written: a router keeps it on flash.
const SAVE_MS: u64 = HOUR;

/// Bytes up and down.
type Moved = (u64, u64);
type Names = BTreeMap<String, Moved>;

fn add(to: &mut Moved, (up, down): Moved) {
    to.0 = to.0.saturating_add(up);
    to.1 = to.1.saturating_add(down);
}

/// Leaves the `keep` names with the most traffic and puts the others together.
fn trim(names: &mut Names, keep: usize) {
    let mut sizes: Vec<_> = names
        .iter()
        .filter(|(name, _)| !name.is_empty())
        .map(|(name, (up, down))| (std::cmp::Reverse(up.saturating_add(*down)), name.clone()))
        .collect();
    if sizes.len() <= keep {
        return;
    }
    sizes.sort();
    for (_, name) in sizes.split_off(keep) {
        let moved = names.remove(&name).unwrap_or_default();
        add(names.entry(String::new()).or_default(), moved);
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Column {
    /// Hours or days since the Unix epoch.
    at: u64,
    clients: Names,
    outbounds: Names,
}

/// Columns of one width, the newest last; hours or days without traffic have none.
#[derive(Clone, Debug, PartialEq)]
struct Columns {
    width: u64,
    kept: usize,
    columns: VecDeque<Column>,
}

impl Columns {
    fn new(width: u64, kept: usize) -> Columns {
        Columns {
            width,
            kept,
            columns: VecDeque::new(),
        }
    }

    /// Leaves the newest `kept` columns up to `now_ms` and as many after it, not those of the last
    /// day or month: a clock that is wrong for a while would push out what a right one wrote.
    fn evict(&mut self, now_ms: u64) {
        let now = now_ms / self.width;
        let ahead = self.columns.partition_point(|column| column.at <= now);
        self.columns.truncate(ahead + self.kept);
        self.columns.drain(..ahead.saturating_sub(self.kept));
    }

    fn add(&mut self, at: u64, clients: &Names, outbounds: &Names) {
        let index = self.columns.partition_point(|column| column.at < at);
        if self.columns.get(index).is_none_or(|column| column.at != at) {
            let column = Column {
                at,
                ..Column::default()
            };
            self.columns.insert(index, column);
        }
        let column = &mut self.columns[index];
        for (to, from) in [
            (&mut column.clients, clients),
            (&mut column.outbounds, outbounds),
        ] {
            for (name, moved) in from {
                add(to.entry(name.clone()).or_default(), *moved);
            }
            trim(to, NAMES);
        }
    }
}

#[derive(Clone, Copy)]
enum By {
    Client,
    Outbound,
}

impl By {
    fn of(self, column: &Column) -> &Names {
        match self {
            By::Client => &column.clients,
            By::Outbound => &column.outbounds,
        }
    }
}

struct Book {
    hours: Columns,
    days: Columns,
    people: People,
    /// Where it is kept; `None` without a `cache`.
    file: Option<PathBuf>,
    /// A file was read, or this history was written to one: no other is added to it, which may
    /// hold the same traffic.
    joined: bool,
    changed: bool,
    saved_ms: u64,
}

impl Book {
    fn new(now_ms: u64) -> Book {
        Book {
            hours: Columns::new(HOUR, HOURS),
            days: Columns::new(DAY, DAYS),
            people: People::default(),
            file: None,
            joined: false,
            changed: false,
            saved_ms: now_ms,
        }
    }

    fn gather(&mut self, monitor: &Monitor, now_ms: u64) {
        let mut clients = Names::new();
        let mut outbounds = Names::new();
        for (flow, moved) in monitor.take_traffic() {
            let client = flow.source.map_or_else(String::new, |source| {
                self.people
                    .client(&flow.inbound, flow.user.as_deref(), source)
            });
            add(clients.entry(client).or_default(), moved);
            add(outbounds.entry(flow.exit).or_default(), moved);
        }
        if clients.is_empty() {
            return;
        }
        for columns in [&mut self.hours, &mut self.days] {
            columns.add(now_ms / columns.width, &clients, &outbounds);
            columns.evict(now_ms);
        }
        self.changed = true;
    }

    /// Follows the configuration: whose an address is, and where the history is kept.
    fn configure(&mut self, options: &Config, now_ms: u64) {
        self.people = People::of(options);
        let file = options
            .sections
            .get::<CacheFileOptions>("cache")
            .filter(|cache| cache.enabled)
            .and_then(|cache| saved::directory(&cache.path, &cache.cache_id).ok())
            .map(|(_, scope)| scope.join("traffic"));
        if file == self.file {
            return;
        }
        self.save(now_ms);
        self.file = file;
        let Some(path) = &self.file else { return };
        self.changed = !self.days.columns.is_empty();
        if !std::mem::replace(&mut self.joined, true)
            && let Some((hours, days)) = saved::load(path, MAGIC, decode)
        {
            for (columns, stored) in [(&mut self.hours, hours), (&mut self.days, days)] {
                for column in stored {
                    columns.add(column.at, &column.clients, &column.outbounds);
                }
                columns.evict(now_ms);
            }
        }
    }

    fn save(&mut self, now_ms: u64) {
        self.saved_ms = now_ms;
        let Some(path) = self.file.as_ref().filter(|_| self.changed) else {
            return;
        };
        match saved::save(path, MAGIC, &self.encode()) {
            Ok(()) => self.changed = false,
            Err(error) => tracing::warn!("traffic history: {error}"),
        }
    }

    /// The columns within [`LARGEST`]: names are the clients' and may be long.
    fn encode(&self) -> Vec<u8> {
        let mut keep = NAMES;
        loop {
            let mut encoder = Encoder::new();
            for columns in [&self.hours, &self.days] {
                encoder.u32(columns.columns.len() as u32);
                for column in &columns.columns {
                    encoder.u64(column.at);
                    for names in [&column.clients, &column.outbounds] {
                        let mut names = names.clone();
                        trim(&mut names, keep);
                        encoder.u32(names.len() as u32);
                        for (name, (up, down)) in &names {
                            encoder.str(name).u64(*up).u64(*down);
                        }
                    }
                }
            }
            let bytes = encoder.finish();
            if bytes.len() <= LARGEST || keep == 0 {
                return bytes;
            }
            keep /= 2;
        }
    }

    fn view(&self, range: &str, by: By, now_ms: u64) -> Result<Value, String> {
        let (columns, shown) = match range {
            "24h" => (&self.hours, HOURS),
            "7d" => (&self.days, 7),
            "30d" => (&self.days, DAYS),
            _ => return Err("range: expected 24h, 7d or 30d".into()),
        };
        let mut month = Names::new();
        let today = now_ms / DAY;
        let mut total = (0, 0);
        for column in &self.days.columns {
            if column.at > today || column.at + DAYS as u64 <= today {
                continue;
            }
            for (name, moved) in by.of(column) {
                add(month.entry(name.clone()).or_default(), *moved);
                add(&mut total, *moved);
            }
        }
        let mut names: Vec<_> = month.into_iter().collect();
        names.sort_by_key(|(name, (up, down))| {
            (name.is_empty(), std::cmp::Reverse(up.saturating_add(*down)))
        });
        let column = |columns: &Columns, at| {
            let known = columns.columns.iter().find(|column| column.at == at);
            known
                .map(|column| by.of(column).clone())
                .unwrap_or_default()
        };
        let mut day = (0, 0);
        for moved in column(&self.days, today).values() {
            add(&mut day, *moved);
        }
        let end = now_ms / columns.width;
        let series = (0..shown as u64).rev().map(|back| {
            let at = end.saturating_sub(back);
            let names = column(columns, at)
                .into_iter()
                .map(|(name, moved)| Member::new(name, pair(moved)))
                .collect();
            array([number(at * columns.width), Value::Object(names)])
        });
        Ok(obj([
            ("range", text(range)),
            (
                "by",
                text(match by {
                    By::Client => "client",
                    By::Outbound => "outbound",
                }),
            ),
            ("bucket", number(columns.width)),
            ("stored", Value::Bool(self.file.is_some())),
            ("names", array(names.iter().map(|(name, _)| text(name)))),
            ("series", array(series)),
            ("today", pair(day)),
            ("month", pair(total)),
        ]))
    }
}

fn pair((up, down): Moved) -> Value {
    array([number(up), number(down)])
}

fn decode(fields: &mut Decoder<'_>) -> Option<(Vec<Column>, Vec<Column>)> {
    fn names(fields: &mut Decoder<'_>) -> Option<Names> {
        (0..fields.u32()?)
            .map(|_| Some((fields.str()?.to_string(), (fields.u64()?, fields.u64()?))))
            .collect()
    }
    let mut columns = || {
        (0..fields.u32()?)
            .map(|_| {
                Some(Column {
                    at: fields.u64()?,
                    clients: names(fields)?,
                    outbounds: names(fields)?,
                })
            })
            .collect::<Option<Vec<_>>>()
    };
    Some((columns()?, columns()?))
}

fn now_ms() -> u64 {
    unix_ms(host_now())
}

pub(crate) struct History {
    book: Arc<Mutex<Book>>,
    monitor: Arc<Monitor>,
}

impl History {
    /// Gathers in a task of its own for as long as this lives.
    pub(crate) fn start(monitor: Arc<Monitor>, options: &Config) -> History {
        let now = now_ms();
        let mut book = Book::new(now);
        book.configure(options, now);
        let book = Arc::new(Mutex::new(book));
        ours_api::task::spawn(follow(Arc::downgrade(&book), Arc::clone(&monitor)));
        History { book, monitor }
    }

    pub(crate) fn configure(&self, options: &Config) {
        let mut book = lock(&self.book);
        // What moved so far is counted for whom the addresses were until now.
        book.gather(&self.monitor, now_ms());
        book.configure(options, now_ms());
    }

    pub(crate) fn save(&self) {
        let mut book = lock(&self.book);
        book.gather(&self.monitor, now_ms());
        book.save(now_ms());
    }

    /// Whose connection it is: its user or the WireGuard peer it came through, empty for neither.
    pub(crate) fn user(&self, metadata: &Metadata) -> String {
        let source = metadata.source.ip();
        lock(&self.book)
            .people
            .user(&metadata.inbound, metadata.user(), source)
            .unwrap_or_default()
    }

    /// Answers `GET traffic`: `query` is `range=24h|7d|30d&by=client|outbound`.
    pub(crate) fn answer(&self, query: &str) -> Result<Value, String> {
        let given: HashMap<_, _> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .collect();
        let by = match given.get("by").copied().unwrap_or("client") {
            "client" => By::Client,
            "outbound" => By::Outbound,
            _ => return Err("by: expected client or outbound".into()),
        };
        let range = given.get("range").copied().unwrap_or("24h");
        let mut book = lock(&self.book);
        book.gather(&self.monitor, now_ms());
        book.view(range, by, now_ms())
    }
}

async fn follow(book: Weak<Mutex<Book>>, monitor: Arc<Monitor>) {
    loop {
        tokio::time::sleep(GATHER).await;
        let Some(book) = book.upgrade() else { return };
        let mut book = lock(&book);
        let now = now_ms();
        book.gather(&monitor, now);
        // A clock set back must not put the next write off for as long.
        if now.abs_diff(book.saved_ms) >= SAVE_MS {
            book.save(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::config::{Config, Decoded};
    use ours_api::{Metadata, Network};

    /// A Tuesday, 2023-11-14 22:13:20 UTC.
    const NOW: u64 = 1_700_000_000_000;

    fn connection(monitor: &Monitor, id: usize, source: &str, exit: &str) {
        let source = format!("{source}:1").parse().unwrap();
        let mut metadata = Metadata::new("in".into(), "test", Network::Tcp, source, source.into());
        metadata.id = id;
        monitor.register(Arc::new(metadata));
        monitor.update(id, |s| s.chain = vec!["group".into(), exit.into()]);
    }

    fn cached(directory: &std::path::Path) -> Config {
        let mut config = Config::default();
        let options = CacheFileOptions {
            enabled: true,
            path: directory.display().to_string(),
            ..Default::default()
        };
        config.sections.insert("cache", Decoded::new(options));
        config
    }

    fn compact(value: &Value) -> String {
        let mut text = String::new();
        ours_json::write_compact(&mut text, value);
        text
    }

    fn view(book: &Book, range: &str, by: By, now: u64) -> String {
        compact(&book.view(range, by, now).unwrap())
    }

    /// The traffic of every column shown, oldest first, those without any left out.
    fn columns(book: &Book, range: &str, by: By, now: u64) -> (usize, Vec<String>) {
        let view = book.view(range, by, now).unwrap();
        let Some(Value::Array(series)) = crate::api::get(&view, "series") else {
            panic!("no series")
        };
        let shown = series
            .iter()
            .map(|column| compact(&column.value))
            .filter(|column| !column.ends_with(",{}]"))
            .collect();
        (series.len(), shown)
    }

    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ours-history-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn a_long_connection_is_counted_in_the_hours_it_moved_bytes_in() {
        let monitor = Monitor::default();
        let mut book = Book::new(NOW);
        connection(&monitor, 1, "10.0.0.1", "de");
        let counters = monitor.counters(1).unwrap();
        counters.set(10, 100);
        book.gather(&monitor, NOW);
        counters.set(30, 300);
        // Past midnight.
        let later = NOW + 2 * HOUR;
        book.gather(&monitor, later);
        monitor.finish(1);
        book.gather(&monitor, later);
        let hour = NOW / HOUR * HOUR;
        assert_eq!(
            columns(&book, "24h", By::Client, later),
            (
                24,
                vec![
                    format!("[{hour},{{\"10.0.0.1\":[10,100]}}]"),
                    format!("[{},{{\"10.0.0.1\":[20,200]}}]", hour + 2 * HOUR),
                ]
            )
        );
        let day = NOW / DAY * DAY;
        assert_eq!(
            columns(&book, "7d", By::Outbound, later),
            (
                7,
                vec![
                    format!("[{day},{{\"de\":[10,100]}}]"),
                    format!("[{},{{\"de\":[20,200]}}]", day + DAY),
                ]
            )
        );
        let month = view(&book, "30d", By::Client, later);
        assert!(
            month.contains(r#""today":[20,200],"month":[30,300]"#)
                && month.contains(r#""bucket":86400000,"stored":false,"names":["10.0.0.1"]"#),
            "{month}"
        );
        // Out of a day, then out of a month.
        let (_, hours) = columns(&book, "24h", By::Client, NOW + 30 * HOUR);
        assert!(hours.is_empty(), "{hours:?}");
        let month = view(&book, "30d", By::Client, NOW + 40 * DAY);
        assert!(month.contains(r#""month":[0,0]"#), "{month}");
        assert!(book.view("1h", By::Client, NOW).is_err());
    }

    #[test]
    fn a_clock_wrong_for_a_while_leaves_the_history() {
        let directory = directory("clock");
        let config = cached(&directory);
        for wrong in [NOW + 400 * DAY, NOW - 400 * DAY, 0] {
            let _ = std::fs::remove_dir_all(&directory);
            let monitor = Monitor::default();
            let mut id = 0;
            // A run of its own for each, as the clock of a router is set after its start.
            let mut run = |now, bytes| {
                let mut book = Book::new(now);
                book.configure(&config, now);
                id += 1;
                connection(&monitor, id, "10.0.0.1", "de");
                monitor.counters(id).unwrap().set(bytes, 0);
                book.gather(&monitor, now);
                book.save(now);
                book
            };
            for back in (0..20).rev() {
                run(NOW - back * DAY, 1);
            }
            run(wrong, 1000);
            let book = run(NOW, 10);
            let (_, days) = columns(&book, "30d", By::Client, NOW);
            assert_eq!(days.len(), 20, "{wrong}");
            let month = view(&book, "30d", By::Client, NOW);
            assert!(
                month.contains(r#""today":[11,0],"month":[30,0]"#),
                "{wrong}: {month}"
            );
            // The next day starts anew.
            let next = view(&book, "30d", By::Client, NOW + DAY);
            assert!(next.contains(r#""today":[0,0]"#), "{wrong}: {next}");
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_column_names_those_with_the_most_traffic() {
        let monitor = Monitor::default();
        let mut book = Book::new(NOW);
        for id in 0..200 {
            connection(&monitor, id, &format!("10.0.0.{id}"), "de");
            monitor.counters(id).unwrap().set(id as u64 + 1, 0);
        }
        book.gather(&monitor, NOW);
        let clients = &book.days.columns[0].clients;
        assert_eq!(clients.len(), NAMES + 1);
        assert!(clients.contains_key("10.0.0.199") && !clients.contains_key("10.0.0.135"));
        assert_eq!(
            clients.values().map(|(up, _)| up).sum::<u64>(),
            200 * 201 / 2
        );
        let shown = view(&book, "7d", By::Client, NOW);
        assert!(
            shown.contains(r#""names":["10.0.0.199","10.0.0.198""#),
            "{shown}"
        );
        assert!(shown.contains(r#""10.0.0.136",""],"series""#), "{shown}");
    }

    #[test]
    fn the_history_survives_a_restart_and_is_added_to_once() {
        let directory = directory("restart");
        let config = cached(&directory);
        let monitor = Monitor::default();
        let start = |now| {
            let mut book = Book::new(now);
            book.configure(&config, now);
            book
        };
        let mut book = start(NOW);
        connection(&monitor, 1, "10.0.0.1", "de");
        monitor.counters(1).unwrap().set(10, 100);
        book.gather(&monitor, NOW);
        book.save(NOW);
        let before = (book.hours.clone(), book.days.clone());

        let mut book = start(NOW);
        assert_eq!((book.hours.clone(), book.days.clone()), before);
        // Without a cache for a while, then with the same one again.
        monitor.counters(1).unwrap().set(15, 100);
        book.gather(&monitor, NOW);
        book.configure(&Config::default(), NOW);
        assert!(view(&book, "7d", By::Client, NOW).contains(r#""stored":false"#));
        book.configure(&config, NOW);
        let today = view(&book, "7d", By::Client, NOW);
        assert!(today.contains(r#""today":[15,100]"#), "{today}");
        assert!(today.contains(r#""stored":true"#), "{today}");
        book.save(NOW);

        let file = directory.join("default/traffic");
        let mut bytes = std::fs::read(&file).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&file, bytes).unwrap();
        assert!(start(NOW).days.columns.is_empty(), "a damaged file");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn long_names_do_not_grow_the_file_without_end() {
        let mut book = Book::new(NOW);
        let names: Names = (0..NAMES)
            .map(|n| (format!("{n}-{}", "x".repeat(200)), (1, 1)))
            .collect();
        for back in 0..HOURS as u64 {
            book.hours.add(NOW / HOUR - back, &names, &names);
        }
        for back in 0..DAYS as u64 {
            book.days.add(NOW / DAY - back, &names, &names);
        }
        let bytes = book.encode();
        assert!(bytes.len() <= LARGEST, "{}", bytes.len());
        let (hours, days) = decode(&mut Decoder::new(&bytes)).unwrap();
        assert_eq!((hours.len(), days.len()), (HOURS, DAYS));
        let total: u64 = days[0].clients.values().map(|(up, _)| up).sum();
        assert_eq!(total, NAMES as u64);
    }

    #[tokio::test(start_paused = true)]
    async fn the_file_is_written_once_an_hour() {
        let directory = directory("hourly");
        let file = directory.join("default/traffic");
        let monitor = Arc::new(Monitor::default());
        let mut book = Book::new(now_ms());
        book.configure(&cached(&directory), now_ms());
        let book = Arc::new(Mutex::new(book));
        ours_api::task::spawn(follow(Arc::downgrade(&book), Arc::clone(&monitor)));
        connection(&monitor, 1, "10.0.0.1", "de");
        monitor.counters(1).unwrap().set(1, 1);
        tokio::time::sleep(GATHER * 3).await;
        assert_eq!(lock(&book).days.columns.len(), 1, "gathered on its own");
        assert!(!file.exists(), "written before the hour is over");
        lock(&book).saved_ms -= SAVE_MS;
        tokio::time::sleep(GATHER * 2).await;
        assert!(file.exists(), "not written after an hour");
        std::fs::remove_file(&file).unwrap();
        lock(&book).saved_ms -= SAVE_MS;
        tokio::time::sleep(GATHER * 2).await;
        assert!(!file.exists(), "written without a change");
        let _ = std::fs::remove_dir_all(&directory);
    }
}
