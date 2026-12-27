//! What the DNS client keeps in the cache file: its answers with `store_dns`, and with
//! `store_rdrc` the responses legacy address limits rejected (sing-box's RDRC), so a restart
//! does not ask again what was turned down.

use ours_api::lock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ours_api::cache::{Cache, Journal, Snapshot, Store};
use ours_journal::{Decoder, Encoder};

use crate::client::Subnet;
use crate::message::{Message, Question};

/// When an instant is by the wall clock, which goes on across restarts.
#[expect(
    clippy::disallowed_methods,
    reason = "expiries are read back at start, before ntp measures; the host's time keeps one frame"
)]
pub(crate) fn wall(at: Instant) -> SystemTime {
    let (now, wall) = (Instant::now(), SystemTime::now());
    if at >= now {
        wall + (at - now)
    } else {
        wall - (now - at)
    }
}

/// The instant of a wall clock time, if this process can tell it.
#[expect(
    clippy::disallowed_methods,
    reason = "expiries are read back at start, before ntp measures; the host's time keeps one frame"
)]
pub(crate) fn monotonic(at: SystemTime) -> Option<Instant> {
    match at.duration_since(SystemTime::now()) {
        Ok(ahead) => Instant::now().checked_add(ahead),
        Err(behind) => Instant::now().checked_sub(behind.duration()),
    }
}

fn seconds(at: SystemTime) -> i64 {
    match at.duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs() as i64,
        Err(before) => -(before.duration().as_secs() as i64),
    }
}

fn from_seconds(seconds: i64) -> SystemTime {
    if seconds >= 0 {
        UNIX_EPOCH + Duration::from_secs(seconds as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs())
    }
}

const ANSWER: u8 = 0;
const CLEAR: u8 = 1;

/// An answer as the cache holds it, its server known by tag.
pub(crate) struct Answer {
    pub tag: String,
    pub subnet: Option<Subnet>,
    pub environment: u64,
    pub question: Question,
    /// `None` with `disable_expire`.
    pub expires: Option<SystemTime>,
    pub response: Message,
}

pub(crate) enum AnswerRecord {
    Answer(Box<Answer>),
    /// The cache was emptied.
    Clear,
}

pub(crate) fn answer_record(answer: &Answer) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder.u8(ANSWER).str(&answer.tag);
    match answer.subnet {
        None => encoder.u8(0),
        Some(Subnet {
            addr: IpAddr::V4(addr),
            bits,
        }) => encoder.u8(4).u32(u32::from(addr)).u8(bits),
        Some(Subnet {
            addr: IpAddr::V6(addr),
            bits,
        }) => encoder.u8(6).u128(u128::from(addr)).u8(bits),
    };
    encoder
        .u64(answer.environment)
        .bytes(&Message::query(answer.question.clone()).write());
    match answer.expires {
        Some(expires) => encoder.u8(1).i64(seconds(expires)),
        None => encoder.u8(0),
    };
    encoder.bytes(&answer.response.write()).finish()
}

pub(crate) fn clear_record() -> Vec<u8> {
    vec![CLEAR]
}

pub(crate) fn decode_answer(bytes: &[u8]) -> Option<AnswerRecord> {
    let mut decoder = Decoder::new(bytes);
    let record = match decoder.u8()? {
        ANSWER => {
            let tag = decoder.str()?.to_string();
            let subnet = match decoder.u8()? {
                0 => None,
                4 => Some(Subnet {
                    addr: IpAddr::from(std::net::Ipv4Addr::from(decoder.u32()?)),
                    bits: decoder.u8()?,
                }),
                6 => Some(Subnet {
                    addr: IpAddr::from(std::net::Ipv6Addr::from(decoder.u128()?)),
                    bits: decoder.u8()?,
                }),
                _ => return None,
            };
            let environment = decoder.u64()?;
            let question = Message::parse(decoder.bytes()?)
                .ok()?
                .questions
                .into_iter()
                .next()?;
            let expires = match decoder.u8()? {
                0 => None,
                1 => Some(from_seconds(decoder.i64()?)),
                _ => return None,
            };
            let response = Message::parse(decoder.bytes()?).ok()?;
            AnswerRecord::Answer(Box::new(Answer {
                tag,
                subnet,
                environment,
                question,
                expires,
                response,
            }))
        }
        CLEAR => AnswerRecord::Clear,
        _ => return None,
    };
    decoder.is_empty().then_some(record)
}

const REJECTED: u8 = 0;
const FORGET: u8 = 1;

/// A question to a server by tag, as RDRC keys it.
type RdrcKey = (String, String, u16);

/// Responses rejected by a legacy address limit, remembered for `rdrc_timeout`: asking the same
/// server the same again fails at once.
pub(crate) struct Rdrc {
    timeout: Duration,
    entries: Mutex<HashMap<RdrcKey, SystemTime>>,
    journal: Mutex<Option<Arc<dyn Journal>>>,
}

/// Names in lower case, as the answer cache keys them: a 0x20-cased query finds the rejection a
/// refresh saved.
fn key(tag: &str, question: &Question) -> RdrcKey {
    (
        tag.to_string(),
        question.name.to_string().to_ascii_lowercase(),
        question.qtype,
    )
}

impl Rdrc {
    /// The rejections `cache` holds and have not expired.
    #[expect(
        clippy::disallowed_methods,
        reason = "expiries are read back at start, before ntp measures; the host's time keeps one frame"
    )]
    pub fn load(cache: &dyn Cache) -> HashMap<RdrcKey, SystemTime> {
        let now = SystemTime::now();
        let mut entries = HashMap::new();
        for record in cache.load(Store::Rdrc) {
            let mut decoder = Decoder::new(&record);
            match decoder.u8() {
                Some(REJECTED) => {
                    if let (Some(tag), Some(name), Some(qtype), Some(expires)) =
                        (decoder.str(), decoder.str(), decoder.u16(), decoder.i64())
                    {
                        let expires = from_seconds(expires);
                        if expires > now {
                            entries.insert((tag.to_string(), name.to_string(), qtype), expires);
                        }
                    }
                }
                Some(FORGET) => {
                    if let Some(tag) = decoder.str() {
                        entries.retain(|(known, _, _), _| known != tag);
                    }
                }
                _ => {}
            }
        }
        entries
    }

    /// Remembers rejections in `cache` from now on, starting with `entries`.
    pub fn open(
        cache: &dyn Cache,
        timeout: Duration,
        entries: HashMap<RdrcKey, SystemTime>,
    ) -> Arc<Rdrc> {
        let rdrc = Arc::new(Rdrc {
            timeout,
            entries: Mutex::new(entries),
            journal: Mutex::new(None),
        });
        let owner: Weak<dyn Snapshot> = Arc::downgrade(&rdrc) as Weak<Rdrc>;
        *lock(&rdrc.journal) = cache.journal(Store::Rdrc, &rdrc.snapshot(), owner);
        rdrc
    }

    pub fn entries(&self) -> HashMap<RdrcKey, SystemTime> {
        lock(&self.entries).clone()
    }

    fn append(&self, record: &[u8]) {
        if let Some(journal) = lock(&self.journal).as_ref() {
            journal.append(record);
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "expiries are read back at start, before ntp measures; the host's time keeps one frame"
    )]
    pub fn rejected(&self, tag: &str, question: &Question) -> bool {
        let key = key(tag, question);
        let mut entries = lock(&self.entries);
        match entries.get(&key) {
            Some(expires) if *expires > SystemTime::now() => true,
            Some(_) => {
                entries.remove(&key);
                false
            }
            None => false,
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "expiries are read back at start, before ntp measures; the host's time keeps one frame"
    )]
    pub fn save(&self, tag: &str, question: &Question) {
        let expires = SystemTime::now() + self.timeout;
        let key = key(tag, question);
        let record = rejected_record(&key, expires);
        lock(&self.entries).insert(key, expires);
        self.append(&record);
    }

    /// Forgets what the server `tag` was: a reload replaced it.
    pub fn forget(&self, tag: &str) {
        lock(&self.entries).retain(|(known, _, _), _| known != tag);
        self.append(&Encoder::new().u8(FORGET).str(tag).finish());
    }
}

fn rejected_record((tag, name, qtype): &RdrcKey, expires: SystemTime) -> Vec<u8> {
    Encoder::new()
        .u8(REJECTED)
        .str(tag)
        .str(name)
        .u16(*qtype)
        .i64(seconds(expires))
        .finish()
}

impl Snapshot for Rdrc {
    #[expect(
        clippy::disallowed_methods,
        reason = "expiries are read back at start, before ntp measures; the host's time keeps one frame"
    )]
    fn snapshot(&self) -> Vec<Vec<u8>> {
        let now = SystemTime::now();
        let entries = lock(&self.entries);
        entries
            .iter()
            .filter(|(_, expires)| **expires > now)
            .map(|(key, expires)| rejected_record(key, *expires))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Name, TYPE_A};

    #[test]
    fn answers_read_back() {
        let question = Question::new(Name::parse("example.com").unwrap(), TYPE_A);
        let mut response = Message::query(question.clone());
        response.id = 7;
        let answer = Answer {
            tag: "remote".to_string(),
            subnet: Some(Subnet {
                addr: IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
                bits: 56,
            }),
            environment: 9,
            question: question.clone(),
            expires: Some(UNIX_EPOCH + Duration::from_secs(1_800_000_000)),
            response: response.clone(),
        };
        let Some(AnswerRecord::Answer(read)) = decode_answer(&answer_record(&answer)) else {
            panic!("not an answer")
        };
        assert_eq!(read.tag, "remote");
        assert_eq!(read.subnet, answer.subnet);
        assert_eq!(read.environment, 9);
        assert_eq!(read.question, question);
        assert_eq!(read.expires, answer.expires);
        assert_eq!(read.response.write(), response.write());
        assert!(matches!(
            decode_answer(&clear_record()),
            Some(AnswerRecord::Clear)
        ));
        assert!(decode_answer(&[ANSWER, 1]).is_none());
    }

    #[test]
    fn a_rejection_holds_in_any_case() {
        let rdrc = Rdrc {
            timeout: Duration::from_secs(60),
            entries: Mutex::new(HashMap::new()),
            journal: Mutex::new(None),
        };
        rdrc.save(
            "remote",
            &Question::new(Name::parse("example.com").unwrap(), TYPE_A),
        );
        assert!(rdrc.rejected(
            "remote",
            &Question::new(Name::parse("ExAmPle.CoM").unwrap(), TYPE_A)
        ));
    }

    #[test]
    fn wall_and_monotonic_agree() {
        let started = Instant::now();
        let at = started + Duration::from_secs(30);
        let back = monotonic(wall(at)).unwrap();
        // The two clocks are read one after the other: they differ by the time in between.
        let apart = back.max(at) - back.min(at);
        assert!(
            apart <= started.elapsed() + Duration::from_millis(1),
            "{apart:?} apart"
        );
        assert_eq!(
            from_seconds(seconds(UNIX_EPOCH + Duration::from_secs(5))),
            UNIX_EPOCH + Duration::from_secs(5)
        );
    }
}
