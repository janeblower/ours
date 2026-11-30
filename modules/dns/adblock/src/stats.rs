//! Statistics: counters by hour, and by day the names, clients, lists and upstreams seen most.
//! Kept for the retention, written to disk at most every few minutes and on exit, so the flash
//! of a router is not worn by them.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ours_json::{Member, Node, Value};

/// How many names, clients, lists or upstreams a day keeps; the rarest go first.
const DAY_CAP: usize = 1000;
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Answered,
    Blocked,
    BlockedCname,
    Allowed,
    Rewritten,
    /// Filtering off, paused, or skipped for the upstream, the rule or the client.
    NotChecked,
    Failed,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Answered => "answered",
            Outcome::Blocked => "blocked",
            Outcome::BlockedCname => "blocked_cname",
            Outcome::Allowed => "allowed",
            Outcome::Rewritten => "rewritten",
            Outcome::NotChecked => "not_checked",
            Outcome::Failed => "failed",
        }
    }

    pub fn blocked(self) -> bool {
        matches!(self, Outcome::Blocked | Outcome::BlockedCname)
    }
}

/// One query as statistics count it.
pub struct Event<'a> {
    /// Seconds since the epoch.
    pub time: u64,
    pub domain: &'a str,
    pub client: &'a str,
    pub outcome: Outcome,
    pub list: Option<&'a str>,
    pub upstream: &'a str,
    pub micros: u64,
    pub cached: bool,
}

#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Hour {
    hour: u64,
    total: u64,
    blocked: u64,
    allowed: u64,
    rewritten: u64,
    cached: u64,
    micros: u64,
}

#[derive(Default, Debug, PartialEq)]
struct Day {
    day: u64,
    queried: HashMap<Box<str>, u64>,
    blocked: HashMap<Box<str>, u64>,
    /// Queries and blocked queries.
    clients: HashMap<Box<str>, [u64; 2]>,
    lists: HashMap<Box<str>, u64>,
    /// Queries, microseconds and queries not checked.
    upstreams: HashMap<Box<str>, [u64; 3]>,
}

fn bump<'a, T: Default>(
    map: &'a mut HashMap<Box<str>, T>,
    key: &str,
    rank: fn(&T) -> u64,
) -> Option<&'a mut T> {
    if !map.contains_key(key) && map.len() >= DAY_CAP {
        map.retain(|_, value| rank(value) > 1);
        if map.len() >= DAY_CAP {
            return None;
        }
    }
    Some(map.entry(key.into()).or_default())
}

#[derive(Debug, PartialEq)]
pub struct Stats {
    hours: VecDeque<Hour>,
    days: VecDeque<Day>,
    retention: u64,
}

/// A summary over a period, for the dashboard.
pub struct Summary {
    pub total: u64,
    pub blocked: u64,
    pub allowed: u64,
    pub rewritten: u64,
    pub cached: u64,
    pub micros: u64,
    /// (start, total, blocked) per bucket of `bucket` seconds.
    pub series: Vec<(u64, u64, u64)>,
    pub bucket: u64,
    pub top_queried: Vec<(String, u64)>,
    pub top_blocked: Vec<(String, u64)>,
    pub top_clients: Vec<(String, u64, u64)>,
    pub lists: Vec<(String, u64)>,
    pub upstreams: Vec<(String, u64, u64, u64)>,
}

impl Stats {
    pub fn new(retention_seconds: u64) -> Stats {
        Stats {
            hours: VecDeque::new(),
            days: VecDeque::new(),
            retention: retention_seconds.max(HOUR),
        }
    }

    pub fn set_retention(&mut self, seconds: u64, now: u64) {
        self.retention = seconds.max(HOUR);
        self.expire(now);
    }

    fn expire(&mut self, now: u64) {
        let oldest = now.saturating_sub(self.retention);
        while self
            .hours
            .front()
            .is_some_and(|hour| hour.hour * HOUR + HOUR <= oldest)
        {
            self.hours.pop_front();
        }
        while self
            .days
            .front()
            .is_some_and(|day| day.day * DAY + DAY <= oldest)
        {
            self.days.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.hours.clear();
        self.days.clear();
    }

    pub fn record(&mut self, event: &Event<'_>) {
        let hour_index = event.time / HOUR;
        if self.hours.back().is_none_or(|hour| hour.hour < hour_index) {
            self.hours.push_back(Hour {
                hour: hour_index,
                ..Hour::default()
            });
            self.expire(event.time);
        }
        let hour = self.hours.back_mut().expect("pushed");
        hour.total += 1;
        hour.micros += event.micros;
        hour.cached += u64::from(event.cached);
        match event.outcome {
            Outcome::Blocked | Outcome::BlockedCname => hour.blocked += 1,
            Outcome::Allowed => hour.allowed += 1,
            Outcome::Rewritten => hour.rewritten += 1,
            _ => {}
        }
        let day_index = event.time / DAY;
        if self.days.back().is_none_or(|day| day.day < day_index) {
            self.days.push_back(Day {
                day: day_index,
                ..Day::default()
            });
        }
        let day = self.days.back_mut().expect("pushed");
        if let Some(count) = bump(&mut day.queried, event.domain, |count| *count) {
            *count += 1;
        }
        if event.outcome.blocked()
            && let Some(count) = bump(&mut day.blocked, event.domain, |count| *count)
        {
            *count += 1;
        }
        if let Some(counts) = bump(&mut day.clients, event.client, |counts| counts[0]) {
            counts[0] += 1;
            counts[1] += u64::from(event.outcome.blocked());
        }
        if let Some(list) = event.list.filter(|_| event.outcome.blocked())
            && let Some(count) = bump(&mut day.lists, list, |count| *count)
        {
            *count += 1;
        }
        if !event.upstream.is_empty()
            && let Some(counts) = bump(&mut day.upstreams, event.upstream, |counts| counts[0])
        {
            counts[0] += 1;
            counts[1] += event.micros;
            counts[2] += u64::from(event.outcome == Outcome::NotChecked);
        }
    }

    /// The last `period` seconds before `now`: by hour up to a day, by day beyond. The tops
    /// count whole days.
    pub fn summary(&self, period: u64, now: u64) -> Summary {
        let from = now.saturating_sub(period);
        let bucket = if period <= DAY { HOUR } else { DAY };
        let first = from / bucket;
        let count = (now / bucket - first + 1) as usize;
        let mut series: Vec<(u64, u64, u64)> = (0..count)
            .map(|index| ((first + index as u64) * bucket, 0, 0))
            .collect();
        let mut summary = Summary {
            total: 0,
            blocked: 0,
            allowed: 0,
            rewritten: 0,
            cached: 0,
            micros: 0,
            series: Vec::new(),
            bucket,
            top_queried: Vec::new(),
            top_blocked: Vec::new(),
            top_clients: Vec::new(),
            lists: Vec::new(),
            upstreams: Vec::new(),
        };
        for hour in self
            .hours
            .iter()
            .filter(|hour| hour.hour * HOUR + HOUR > from)
        {
            summary.total += hour.total;
            summary.blocked += hour.blocked;
            summary.allowed += hour.allowed;
            summary.rewritten += hour.rewritten;
            summary.cached += hour.cached;
            summary.micros += hour.micros;
            if let Some(slot) = (hour.hour * HOUR / bucket)
                .checked_sub(first)
                .and_then(|index| series.get_mut(index as usize))
            {
                slot.1 += hour.total;
                slot.2 += hour.blocked;
            }
        }
        summary.series = series;
        let days: Vec<&Day> = self
            .days
            .iter()
            .filter(|day| day.day * DAY + DAY > from)
            .collect();
        let mut queried: HashMap<&str, u64> = HashMap::new();
        let mut blocked: HashMap<&str, u64> = HashMap::new();
        let mut clients: HashMap<&str, [u64; 2]> = HashMap::new();
        let mut lists: HashMap<&str, u64> = HashMap::new();
        let mut upstreams: HashMap<&str, [u64; 3]> = HashMap::new();
        for day in days {
            for (name, count) in &day.queried {
                *queried.entry(name).or_default() += count;
            }
            for (name, count) in &day.blocked {
                *blocked.entry(name).or_default() += count;
            }
            for (name, counts) in &day.clients {
                let entry = clients.entry(name).or_default();
                entry[0] += counts[0];
                entry[1] += counts[1];
            }
            for (name, count) in &day.lists {
                *lists.entry(name).or_default() += count;
            }
            for (name, counts) in &day.upstreams {
                let entry = upstreams.entry(name).or_default();
                for (sum, value) in entry.iter_mut().zip(counts) {
                    *sum += value;
                }
            }
        }
        let top = |map: HashMap<&str, u64>| {
            let mut top: Vec<(String, u64)> = map
                .into_iter()
                .map(|(name, count)| (name.to_string(), count))
                .collect();
            top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            top.truncate(10);
            top
        };
        summary.top_queried = top(queried);
        summary.top_blocked = top(blocked);
        summary.lists = top(lists);
        let mut clients: Vec<(String, u64, u64)> = clients
            .into_iter()
            .map(|(name, [total, blocked])| (name.to_string(), total, blocked))
            .collect();
        clients.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        clients.truncate(10);
        summary.top_clients = clients;
        let mut upstreams: Vec<(String, u64, u64, u64)> = upstreams
            .into_iter()
            .map(|(name, [count, micros, skipped])| (name.to_string(), count, micros, skipped))
            .collect();
        upstreams.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        summary.upstreams = upstreams;
        summary
    }

    pub fn to_json(&self) -> String {
        let number = |value: u64| Node::new(Value::Number(value.into()));
        let array = |values: &[u64]| {
            Node::new(Value::Array(
                values.iter().map(|value| number(*value)).collect(),
            ))
        };
        let hours = self
            .hours
            .iter()
            .map(|hour| {
                array(&[
                    hour.hour,
                    hour.total,
                    hour.blocked,
                    hour.allowed,
                    hour.rewritten,
                    hour.cached,
                    hour.micros,
                ])
            })
            .collect();
        let days = self
            .days
            .iter()
            .map(|day| {
                let map = |entries: Vec<(&Box<str>, Node)>| {
                    Node::new(Value::Object(
                        entries
                            .into_iter()
                            .map(|(key, value)| Member::new(key.to_string(), value))
                            .collect(),
                    ))
                };
                Node::new(Value::Object(vec![
                    Member::new("day", number(day.day)),
                    Member::new(
                        "queried",
                        map(day
                            .queried
                            .iter()
                            .map(|(key, count)| (key, number(*count)))
                            .collect()),
                    ),
                    Member::new(
                        "blocked",
                        map(day
                            .blocked
                            .iter()
                            .map(|(key, count)| (key, number(*count)))
                            .collect()),
                    ),
                    Member::new(
                        "clients",
                        map(day
                            .clients
                            .iter()
                            .map(|(key, counts)| (key, array(counts)))
                            .collect()),
                    ),
                    Member::new(
                        "lists",
                        map(day
                            .lists
                            .iter()
                            .map(|(key, count)| (key, number(*count)))
                            .collect()),
                    ),
                    Member::new(
                        "upstreams",
                        map(day
                            .upstreams
                            .iter()
                            .map(|(key, counts)| (key, array(counts)))
                            .collect()),
                    ),
                ]))
            })
            .collect();
        ours_json::to_string_pretty(&Value::Object(vec![
            Member::new("hours", Value::Array(hours)),
            Member::new("days", Value::Array(days)),
        ]))
    }

    /// Statistics written by [`Stats::to_json`]; what does not read is left out.
    pub fn from_json(text: &[u8], retention: u64, now: u64) -> Stats {
        let mut stats = Stats::new(retention);
        let Ok(node) = ours_json::parse(text) else {
            return stats;
        };
        let field = |value: &Value, key: &str| -> Option<Value> {
            match value {
                Value::Object(members) => members
                    .iter()
                    .find(|member| member.key == key)
                    .map(|member| member.value.value.clone()),
                _ => None,
            }
        };
        let number = |value: &Value| match value {
            Value::Number(number) => number.as_str().parse::<u64>().ok(),
            _ => None,
        };
        let numbers = |value: &Value| -> Vec<u64> {
            match value {
                Value::Array(items) => items
                    .iter()
                    .filter_map(|item| number(&item.value))
                    .collect(),
                _ => Vec::new(),
            }
        };
        let entries = |value: Option<Value>| -> Vec<(String, Value)> {
            match value {
                Some(Value::Object(members)) => members
                    .into_iter()
                    .map(|member| (member.key, member.value.value))
                    .collect(),
                _ => Vec::new(),
            }
        };
        if let Some(Value::Array(hours)) = field(&node.value, "hours") {
            for hour in hours {
                if let [hour, total, blocked, allowed, rewritten, cached, micros] =
                    numbers(&hour.value)[..]
                {
                    stats.hours.push_back(Hour {
                        hour,
                        total,
                        blocked,
                        allowed,
                        rewritten,
                        cached,
                        micros,
                    });
                }
            }
        }
        if let Some(Value::Array(days)) = field(&node.value, "days") {
            for value in days {
                let value = value.value;
                let Some(day) = field(&value, "day").as_ref().and_then(number) else {
                    continue;
                };
                let counts = |key: &str| {
                    entries(field(&value, key))
                        .into_iter()
                        .filter_map(|(name, count)| Some((name.into_boxed_str(), number(&count)?)))
                        .collect()
                };
                let tuples = |key: &str| -> Vec<(Box<str>, Vec<u64>)> {
                    entries(field(&value, key))
                        .into_iter()
                        .map(|(name, counts)| (name.into_boxed_str(), numbers(&counts)))
                        .collect()
                };
                stats.days.push_back(Day {
                    day,
                    queried: counts("queried"),
                    blocked: counts("blocked"),
                    lists: counts("lists"),
                    clients: tuples("clients")
                        .into_iter()
                        .filter_map(|(name, counts)| {
                            Some((name, <[u64; 2]>::try_from(counts).ok()?))
                        })
                        .collect(),
                    upstreams: tuples("upstreams")
                        .into_iter()
                        .filter_map(|(name, counts)| {
                            Some((name, <[u64; 3]>::try_from(counts).ok()?))
                        })
                        .collect(),
                });
            }
        }
        stats.expire(now);
        stats
    }

    /// Writes the statistics to `path` through a file beside it, so a crash leaves the old ones.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension("tmp");
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?
            .write_all(self.to_json().as_bytes())?;
        std::fs::rename(&temporary, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(time: u64, domain: &str, outcome: Outcome) -> Event<'_> {
        Event {
            time,
            domain,
            client: "192.168.1.2",
            outcome,
            list: Some("ads"),
            upstream: "remote",
            micros: 2000,
            cached: outcome == Outcome::Answered,
        }
    }

    #[test]
    fn counts_add_up_by_hour_and_by_day() {
        let start = 1_000 * DAY;
        let mut stats = Stats::new(7 * DAY);
        stats.record(&event(start + 10, "a.example", Outcome::Answered));
        stats.record(&event(start + 20, "ads.example", Outcome::Blocked));
        stats.record(&event(
            start + HOUR + 5,
            "ads.example",
            Outcome::BlockedCname,
        ));
        stats.record(&event(start + HOUR + 6, "ok.example", Outcome::Allowed));
        let summary = stats.summary(DAY, start + HOUR + 10);
        assert_eq!(
            (
                summary.total,
                summary.blocked,
                summary.allowed,
                summary.cached
            ),
            (4, 2, 1, 1)
        );
        assert_eq!(
            summary
                .series
                .iter()
                .map(|(_, total, blocked)| (*total, *blocked))
                .filter(|(total, _)| *total > 0)
                .collect::<Vec<_>>(),
            [(2, 1), (2, 1)]
        );
        assert_eq!(summary.top_blocked, [("ads.example".to_string(), 2)]);
        assert_eq!(summary.top_clients, [("192.168.1.2".to_string(), 4, 2)]);
        assert_eq!(summary.lists, [("ads".to_string(), 2)]);
        assert_eq!(summary.upstreams, [("remote".to_string(), 4, 8000, 0)]);
    }

    #[test]
    fn retention_drops_what_is_older() {
        let start = 1_000 * DAY;
        let mut stats = Stats::new(DAY);
        stats.record(&event(start, "old.example", Outcome::Answered));
        stats.record(&event(start + 3 * DAY, "new.example", Outcome::Answered));
        assert_eq!((stats.hours.len(), stats.days.len()), (1, 1));
        let summary = stats.summary(30 * DAY, start + 3 * DAY);
        assert_eq!(summary.total, 1);
        assert_eq!(summary.bucket, DAY);
    }

    #[test]
    fn statistics_survive_a_restart() {
        let start = 1_000 * DAY;
        let mut stats = Stats::new(7 * DAY);
        stats.record(&event(start, "a.example", Outcome::Blocked));
        stats.record(&event(start + DAY, "b.example", Outcome::Answered));
        let read = Stats::from_json(stats.to_json().as_bytes(), 7 * DAY, start + DAY);
        assert_eq!(read, stats);
        assert_eq!(
            Stats::from_json(b"{\"hours\": 1}", DAY, start),
            Stats::new(DAY)
        );
    }

    #[test]
    fn a_full_day_forgets_the_rarest_names() {
        let mut stats = Stats::new(DAY);
        for index in 0..DAY_CAP + 10 {
            stats.record(&event(5, &format!("n{index}.example"), Outcome::Answered));
        }
        assert!(stats.days[0].queried.len() <= DAY_CAP);
    }
}
