//! The cache in front of the servers (`dns/client.go` in sing-box 1.14.4): answers kept for
//! their TTL, the same question asked of a server only once at a time, stale answers served
//! while they are asked for again when `optimistic` is on, and the query options rules set.
//! With a cache file, answers (`store_dns`) and rejected responses (`store_rdrc`) outlive a
//! restart.

use ours_api::lock;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use ours_api::cache::{Cache, Journal, Snapshot, Store};
use ours_api::options::DomainStrategy;
use tokio::sync::Notify;
use tracing::{debug, info};

use crate::message::{
    Message, OPTION_CLIENT_SUBNET, OPTION_PADDING, Question, RCODE_FORMAT_ERROR, RCODE_NAME_ERROR,
    RCODE_SUCCESS, Record, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_OPT, TYPE_SVCB,
};
use crate::persist::{self, Answer, AnswerRecord, Rdrc};
use crate::response;
use crate::transport::Transport;

/// sing-box's `C.DNSTimeout`.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The smallest cache sing-box keeps.
pub(crate) const MIN_CAPACITY: usize = 1024;

/// A server as the cache tells it apart: two builds of one configured server are two servers,
/// so answers of a server a reload replaced are not served for its successor.
#[derive(Clone)]
pub struct Server {
    id: usize,
    pub transport: Arc<dyn Transport>,
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]", self.transport.kind(), self.transport.tag())
    }
}

impl Server {
    pub fn new(transport: Arc<dyn Transport>) -> Server {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        Server {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            transport,
        }
    }

    pub fn tag(&self) -> &str {
        self.transport.tag()
    }

    pub fn same(&self, other: &Server) -> bool {
        self.id == other.id
    }

    fn environment(&self) -> u64 {
        let environment = self.transport.environment();
        if environment.is_empty() {
            return 0;
        }
        let mut hasher = DefaultHasher::new();
        environment.hash(&mut hasher);
        hasher.finish()
    }
}

pub use ours_dns_types::client::{QueryOptions, Subnet, rcode_name, record_string};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A legacy address limit turned the response down.
    Rejected {
        cached: bool,
    },
    /// The server answered with this error code.
    Rcode(u16),
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Rejected { cached: false } => f.write_str("response rejected"),
            Error::Rejected { cached: true } => f.write_str("response rejected: cached"),
            Error::Rcode(rcode) => f.write_str(&rcode_name(*rcode)),
            Error::Failed(error) => f.write_str(error),
        }
    }
}

/// Whether a legacy address limit takes a response.
pub type Checker = Arc<dyn Fn(&Message) -> bool + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    question: Question,
    server: usize,
    subnet: Option<Subnet>,
    environment: u64,
}

/// A question to a server, told apart by timeout too, as a shorter wait must not wait longer.
type AskKey = (Key, Option<Duration>);

struct Cached {
    response: Message,
    expires: Option<Instant>,
    /// The server's tag, by which the cache file knows it.
    tag: Arc<str>,
}

/// A least recently used map. A hit only stamps its entry: `order` keeps each key under the
/// stamp it was queued with, and a key whose stamp moved on is queued again when it comes up
/// for eviction, so a hit neither clones its key nor reorders the queue.
struct Lru {
    capacity: usize,
    /// The entry, when it was last used and the stamp it is queued under in `order`.
    entries: HashMap<Key, (Cached, u64, u64)>,
    order: BTreeMap<u64, Key>,
    clock: u64,
}

impl Lru {
    fn new(capacity: usize) -> Lru {
        Lru {
            capacity,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            clock: 0,
        }
    }

    fn get(&mut self, key: &Key) -> Option<&Cached> {
        self.clock += 1;
        let (cached, used, _) = self.entries.get_mut(key)?;
        *used = self.clock;
        Some(cached)
    }

    fn insert(&mut self, key: Key, cached: Cached) {
        self.clock += 1;
        if let Some((_, _, queued)) = self.entries.remove(&key) {
            self.order.remove(&queued);
        } else if self.entries.len() >= self.capacity {
            self.evict();
        }
        self.order.insert(self.clock, key.clone());
        self.entries.insert(key, (cached, self.clock, self.clock));
    }

    /// Drops the least recently used entry.
    fn evict(&mut self) {
        while let Some((_, key)) = self.order.pop_first() {
            let Some((_, used, queued)) = self.entries.get_mut(&key) else {
                continue;
            };
            if *used == *queued {
                self.entries.remove(&key);
                return;
            }
            *queued = *used;
            self.order.insert(*used, key);
        }
    }

    fn remove(&mut self, key: &Key) {
        if let Some((_, _, queued)) = self.entries.remove(key) {
            self.order.remove(&queued);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    /// The entries, least recently used first.
    fn by_use(&self) -> Vec<(&Key, &Cached)> {
        let mut entries: Vec<_> = self.entries.iter().collect();
        entries.sort_unstable_by_key(|(_, (_, used, _))| *used);
        entries
            .into_iter()
            .map(|(key, (cached, _, _))| (key, cached))
            .collect()
    }
}

pub struct ClientOptions {
    pub timeout: Option<Duration>,
    pub disable_cache: bool,
    pub disable_expire: bool,
    /// How long past its TTL an answer may still be served while it is asked for again.
    pub optimistic: Option<Duration>,
    pub cache_capacity: u32,
    pub client_subnet: Option<Subnet>,
}

pub struct Client {
    timeout: Duration,
    disable_cache: bool,
    disable_expire: bool,
    optimistic: Option<Duration>,
    client_subnet: Option<Subnet>,
    cache: Option<Mutex<Lru>>,
    /// Questions being asked now; the rest wait for their answers to land in the cache.
    asking: Mutex<HashMap<AskKey, Arc<Notify>>>,
    refreshing: Mutex<HashSet<Key>>,
    persist: Mutex<Persist>,
}

/// Where the client writes down what outlives a restart.
#[derive(Default)]
struct Persist {
    /// The cache file attached last, `Some(None)` for none; `None` until first attached.
    attached: Option<Option<Weak<dyn Cache>>>,
    answers: Option<Arc<dyn Journal>>,
    rdrc: Option<Arc<Rdrc>>,
}

/// Stops the others waiting for a question once its asker is done, however that ends.
struct Asking<'a> {
    client: &'a Client,
    key: AskKey,
    notify: Arc<Notify>,
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        lock(&self.client.asking).remove(&self.key);
        self.notify.notify_waiters();
    }
}

/// What looking in the cache found.
enum Found {
    Fresh(Message, u32),
    Stale(Message),
}

impl Client {
    pub fn new(options: ClientOptions) -> Arc<Client> {
        let capacity = (options.cache_capacity as usize).max(MIN_CAPACITY);
        Arc::new(Client {
            timeout: options
                .timeout
                .filter(|timeout| !timeout.is_zero())
                .unwrap_or(TIMEOUT),
            disable_cache: options.disable_cache,
            disable_expire: options.disable_expire,
            optimistic: options.optimistic,
            client_subnet: options.client_subnet,
            cache: (!options.disable_cache).then(|| Mutex::new(Lru::new(capacity))),
            asking: Mutex::new(HashMap::new()),
            refreshing: Mutex::new(HashSet::new()),
            persist: Mutex::new(Persist::default()),
        })
    }

    pub fn clear(&self) {
        if let Some(cache) = &self.cache {
            lock(cache).clear();
            if let Some(answers) = self.answers() {
                answers.append(&persist::clear_record());
            }
        }
    }

    fn answers(&self) -> Option<Arc<dyn Journal>> {
        lock(&self.persist).answers.clone()
    }

    fn rdrc(&self) -> Option<Arc<Rdrc>> {
        lock(&self.persist).rdrc.clone()
    }

    /// Has `cache` write down the answers and rejections it stores. The first time, the client
    /// starts from what the cache file holds, answers only of the servers `restorable` lets
    /// through; later, a reload that changed the cache file has it start from memory.
    pub fn attach_cache(
        self: &Arc<Self>,
        cache: Option<&Arc<dyn Cache>>,
        servers: &HashMap<String, Server>,
        restorable: &dyn Fn(&str) -> bool,
    ) {
        let mut persist = lock(&self.persist);
        let first = match &persist.attached {
            None => true,
            Some(Some(bound))
                if cache
                    .is_some_and(|cache| std::ptr::addr_eq(bound.as_ptr(), Arc::as_ptr(cache))) =>
            {
                return;
            }
            Some(None) if cache.is_none() => return,
            Some(_) => false,
        };
        let storing = cache.filter(|cache| cache.store_dns() && self.cache.is_some());
        if let (true, Some(cache)) = (first, storing) {
            self.restore(&cache.load(Store::Dns), servers, restorable);
        }
        let owner: Weak<dyn Snapshot> = Arc::downgrade(self) as Weak<Client>;
        persist.answers =
            storing.and_then(|cache| cache.journal(Store::Dns, &self.snapshot(), owner));
        let previous = persist.rdrc.take();
        persist.rdrc = cache.and_then(|cache| {
            let timeout = cache.rdrc_timeout()?;
            // sing-box drops stored rejections at start when it stores answers.
            let entries = match (first, previous) {
                (true, _) if cache.store_dns() => HashMap::new(),
                (true, _) => Rdrc::load(&**cache),
                (false, previous) => previous
                    .map(|previous| previous.entries())
                    .unwrap_or_default(),
            };
            Some(Rdrc::open(&**cache, timeout, entries))
        });
        persist.attached = Some(cache.map(Arc::downgrade));
    }

    fn restore(
        &self,
        records: &[Vec<u8>],
        servers: &HashMap<String, Server>,
        restorable: &dyn Fn(&str) -> bool,
    ) {
        let Some(cache) = &self.cache else { return };
        let mut cache = lock(cache);
        for record in records {
            let answer = match persist::decode_answer(record) {
                Some(AnswerRecord::Answer(answer)) => answer,
                Some(AnswerRecord::Clear) => {
                    cache.clear();
                    continue;
                }
                None => continue,
            };
            let Some(server) = servers.get(&answer.tag).filter(|_| restorable(&answer.tag)) else {
                continue;
            };
            let expires = match (answer.expires, self.disable_expire) {
                (_, true) => None,
                (Some(expires), false) => match persist::monotonic(expires) {
                    Some(expires)
                        if Instant::now() <= expires + self.optimistic.unwrap_or_default() =>
                    {
                        // A clock behind the last run's must not stretch an answer past its TTL.
                        let ttl = answer
                            .response
                            .records()
                            .filter(|record| record.rtype != TYPE_OPT)
                            .map(|record| record.ttl)
                            .max()
                            .unwrap_or(0);
                        Some(expires.min(Instant::now() + Duration::from_secs(u64::from(ttl))))
                    }
                    _ => continue,
                },
                (None, false) => continue,
            };
            let Answer {
                tag,
                subnet,
                environment,
                question,
                response,
                ..
            } = *answer;
            let key = Key {
                question,
                server: server.id,
                subnet,
                environment,
            };
            cache.insert(
                key,
                Cached {
                    response,
                    expires,
                    tag: Arc::from(tag),
                },
            );
        }
    }

    /// Forgets the rejections of the server `tag`: a reload replaced it.
    pub fn forget_rejections(&self, tag: &str) {
        if let Some(rdrc) = self.rdrc() {
            rdrc.forget(tag);
        }
    }

    fn key(
        &self,
        server: &Server,
        question: &Question,
        message: &Message,
        options: &QueryOptions,
    ) -> Key {
        let subnet = if options.remove_client_subnet {
            None
        } else {
            options
                .client_subnet
                .or(self.client_subnet)
                .or_else(|| Subnet::of(message))
        };
        // One cache entry for every case of a name: resolvers vary it (0x20) on purpose.
        Key {
            question: Question {
                name: question.name.to_ascii_lowercase(),
                ..question.clone()
            },
            server: server.id,
            subnet,
            environment: server.environment(),
        }
    }

    /// Asks `server`, through the cache. `id` ties the log lines to a connection.
    pub async fn exchange(
        self: &Arc<Self>,
        id: usize,
        server: &Server,
        message: &Message,
        options: &QueryOptions,
        checker: Option<Checker>,
    ) -> Result<Message, Error> {
        self.exchange_noting(id, server, message, options, checker, None)
            .await
    }

    /// [`Client::exchange`] that sets `cached` when the answer came from the cache.
    pub async fn exchange_noting(
        self: &Arc<Self>,
        id: usize,
        server: &Server,
        message: &Message,
        options: &QueryOptions,
        checker: Option<Checker>,
        cached: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Message, Error> {
        let timeout = options.timeout.unwrap_or(self.timeout);
        match tokio::time::timeout(
            timeout,
            self.exchange_within(id, server, message, options, checker, cached),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(Error::Failed(format!(
                "dns/{server:?}: no answer in {timeout:?}"
            ))),
        }
    }

    async fn exchange_within(
        self: &Arc<Self>,
        id: usize,
        server: &Server,
        message: &Message,
        options: &QueryOptions,
        checker: Option<Checker>,
        cached: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Message, Error> {
        let Some(question) = message.questions.first().cloned() else {
            return Ok(response::status(message, RCODE_FORMAT_ERROR));
        };
        let strategy = options.strategy;
        if (question.qtype == TYPE_A && strategy == DomainStrategy::IPv6Only)
            || (question.qtype == TYPE_AAAA && strategy == DomainStrategy::IPv4Only)
        {
            debug!("[{id}] strategy rejected");
            return Ok(response::status(message, RCODE_SUCCESS));
        }
        let simple = message.questions.len() == 1
            && message.authorities.is_empty()
            && match &message.additionals[..] {
                [] => true,
                [opt] => {
                    opt.rtype == TYPE_OPT
                        && opt.class > 0
                        && opt.ttl == 0
                        && opt
                            .options()
                            .iter()
                            .all(|(code, _)| *code == OPTION_CLIENT_SUBNET)
                }
                _ => false,
            };
        let request = self.prepare(message, options);
        let disable_cache = !simple || self.disable_cache || options.disable_cache;
        let mut asking = None;
        let mut key = None;
        if !disable_cache {
            let mut current = self.key(server, &question, &request, options);
            loop {
                let mut waiting = None;
                {
                    let mut all = lock(&self.asking);
                    let ask_key = (current.clone(), options.timeout);
                    match all.get(&ask_key) {
                        Some(notify) => waiting = Some(Arc::clone(notify)),
                        None => {
                            let notify = Arc::new(Notify::new());
                            all.insert(ask_key.clone(), Arc::clone(&notify));
                            asking = Some(Asking {
                                client: self,
                                key: ask_key,
                                notify,
                            });
                        }
                    }
                }
                let notified = waiting.as_ref().map(|notify| notify.notified());
                tokio::pin!(notified);
                if let Some(notified) = notified.as_mut().as_pin_mut() {
                    notified.enable();
                }
                let usable = match self.load(&current) {
                    Some(Found::Fresh(response, ttl)) => Some((response, Some(ttl))),
                    Some(Found::Stale(response)) if !options.disable_optimistic_cache => {
                        Some((response, None))
                    }
                    _ => None,
                };
                if let Some((mut response, ttl)) = usable {
                    drop(asking.take());
                    if ttl.is_none() {
                        self.refresh(
                            server,
                            current.clone(),
                            request.clone(),
                            options.clone(),
                            checker.clone(),
                        );
                    }
                    if checker.as_ref().is_some_and(|check| !check(&response)) {
                        log_records(id, "rejected", &response);
                        return Err(Error::Rejected { cached: true });
                    }
                    match ttl {
                        Some(ttl) => log_response(id, "cached", &response, Some(ttl)),
                        None => log_response(id, "optimistic", &response, None),
                    }
                    response.id = message.id;
                    in_case_of(&mut response, &question);
                    fit_edns(&mut response, &request);
                    if let Some(cached) = cached {
                        cached.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    return Ok(response);
                }
                let Some(notified) = notified.as_mut().as_pin_mut() else {
                    break;
                };
                notified.await;
                current = self.key(server, &question, &request, options);
            }
            key = Some(current);
            if checker.is_some()
                && self
                    .rdrc()
                    .is_some_and(|rdrc| rdrc.rejected(server.tag(), &question))
            {
                return Err(Error::Rejected { cached: true });
            }
        }
        let response = ask(server, &request).await.map_err(Error::Failed)?;
        let result = self.finish(
            id,
            server,
            &question,
            &request,
            message.id,
            key,
            response,
            options,
            checker.as_deref(),
        );
        drop(asking);
        result
    }

    /// The query as sent: the client subnet set or removed as the options say.
    fn prepare(&self, message: &Message, options: &QueryOptions) -> Message {
        if options.remove_client_subnet {
            return remove_client_subnet(message);
        }
        match options.client_subnet.or(self.client_subnet) {
            Some(subnet) => set_client_subnet(message, subnet),
            None => message.clone(),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the steps of one exchange, split where the cache sits"
    )]
    fn finish(
        &self,
        id: usize,
        server: &Server,
        question: &Question,
        request: &Message,
        message_id: u16,
        key: Option<Key>,
        mut response: Message,
        options: &QueryOptions,
        checker: Option<&(dyn Fn(&Message) -> bool + Send + Sync)>,
    ) -> Result<Message, Error> {
        let rcode = response.rcode();
        let cacheable = rcode == RCODE_SUCCESS || rcode == RCODE_NAME_ERROR;
        if let Some(check) = checker
            && (!cacheable || !check(&response))
        {
            if let (true, Some(_), Some(rdrc)) = (cacheable, &key, self.rdrc()) {
                rdrc.save(server.tag(), question);
            }
            log_records(id, "rejected", &response);
            return Err(Error::Rejected { cached: false });
        }
        let ttl = apply_response_options(question, &mut response, options);
        if let Some(key) = key.filter(|_| cacheable)
            && (key.environment == server.environment() || key.environment == 0)
        {
            self.store(
                server,
                Key {
                    environment: server.environment(),
                    ..key
                },
                &response,
                ttl,
            );
        }
        response.id = message_id;
        fit_edns(&mut response, request);
        log_response(id, "exchanged", &response, Some(ttl));
        Ok(response)
    }

    fn store(&self, server: &Server, key: Key, response: &Message, ttl: u32) {
        let Some(cache) = &self.cache else { return };
        if ttl == 0 {
            return;
        }
        let expires =
            (!self.disable_expire).then(|| Instant::now() + Duration::from_secs(u64::from(ttl)));
        let tag: Arc<str> = Arc::from(server.tag());
        let record = self
            .answers()
            .map(|answers| (answers, answer_of(&key, &tag, response, expires)));
        lock(cache).insert(
            key,
            Cached {
                response: response.clone(),
                expires,
                tag,
            },
        );
        if let Some((answers, record)) = record {
            answers.append(&record);
        }
    }

    fn load(&self, key: &Key) -> Option<Found> {
        let mut cache = lock(self.cache.as_ref()?);
        let cached = cache.get(key)?;
        let Some(expires) = cached.expires else {
            return Some(Found::Fresh(cached.response.clone(), 0));
        };
        let now = Instant::now();
        if now > expires {
            if self
                .optimistic
                .is_some_and(|optimistic| now < expires + optimistic)
            {
                let mut response = cached.response.clone();
                normalize_ttl(&mut response, 1);
                return Some(Found::Stale(response));
            }
            cache.remove(key);
            return None;
        }
        let ttl = (expires - now).as_secs() as u32;
        let mut response = cached.response.clone();
        normalize_ttl(&mut response, ttl);
        Some(Found::Fresh(response, ttl))
    }

    /// Asks again for a stale answer in the background, once at a time per question.
    fn refresh(
        self: &Arc<Self>,
        server: &Server,
        key: Key,
        request: Message,
        options: QueryOptions,
        checker: Option<Checker>,
    ) {
        if !lock(&self.refreshing).insert(key.clone()) {
            return;
        }
        let client = Arc::clone(self);
        let server = server.clone();
        ours_api::task::spawn(async move {
            let timeout = options.timeout.unwrap_or(client.timeout);
            let domain = key.question.name.domain();
            match tokio::time::timeout(timeout, ask(&server, &request)).await {
                Ok(Ok(mut response)) => {
                    let rcode = response.rcode();
                    let good = rcode == RCODE_SUCCESS || rcode == RCODE_NAME_ERROR;
                    if !good || checker.is_some_and(|check| !check(&response)) {
                        if good {
                            debug!("optimistic refresh rejected for {domain}");
                            if let Some(rdrc) = client.rdrc() {
                                rdrc.save(server.tag(), &key.question);
                            }
                        }
                    } else if key.environment == server.environment() || key.environment == 0 {
                        let ttl = apply_response_options(&key.question, &mut response, &options);
                        client.store(
                            &server,
                            Key {
                                environment: server.environment(),
                                ..key.clone()
                            },
                            &response,
                            ttl,
                        );
                        log_response(0, "refreshed", &response, Some(ttl));
                    }
                }
                Ok(Err(error)) => debug!("optimistic refresh failed for {domain}: {error}"),
                Err(_) => debug!("optimistic refresh failed for {domain}: no answer in time"),
            }
            lock(&client.refreshing).remove(&key);
        });
    }

    /// Looks up a domain's addresses through `server` alone, by the options' strategy.
    pub async fn lookup(
        self: &Arc<Self>,
        id: usize,
        server: &Server,
        domain: &str,
        options: &QueryOptions,
        checker: Option<Checker>,
    ) -> Result<Vec<IpAddr>, Error> {
        let name = crate::message::Name::parse(domain.trim_end_matches('.'))
            .map_err(|error| Error::Failed(error.0))?;
        let one =
            |qtype| self.lookup_type(id, server, name.clone(), qtype, options, checker.clone());
        match options.strategy {
            DomainStrategy::IPv4Only => one(TYPE_A).await,
            DomainStrategy::IPv6Only => one(TYPE_AAAA).await,
            strategy => {
                let (v4, v6) = tokio::join!(one(TYPE_A), one(TYPE_AAAA));
                join_families(v4, v6, strategy)
            }
        }
    }

    async fn lookup_type(
        self: &Arc<Self>,
        id: usize,
        server: &Server,
        name: crate::message::Name,
        qtype: u16,
        options: &QueryOptions,
        checker: Option<Checker>,
    ) -> Result<Vec<IpAddr>, Error> {
        let message = Message::query(Question::new(name, qtype));
        if !self.disable_cache && !options.disable_cache {
            let key = self.key(
                server,
                &message.questions[0],
                &self.prepare(&message, options),
                options,
            );
            match self.load(&key) {
                Some(Found::Fresh(response, _)) => {
                    return cached_addresses(id, &response, checker.as_deref(), false);
                }
                Some(Found::Stale(response)) if !options.disable_optimistic_cache => {
                    self.refresh(
                        server,
                        key,
                        self.prepare(&message, options),
                        options.clone(),
                        checker.clone(),
                    );
                    return cached_addresses(id, &response, checker.as_deref(), true);
                }
                _ => {}
            }
        }
        let response = self
            .exchange(id, server, &message, options, checker)
            .await?;
        match response.rcode() {
            RCODE_SUCCESS => Ok(response.addresses()),
            rcode => Err(Error::Rcode(rcode)),
        }
    }
}

/// `response` with no OPT record of a later EDNS version than `request` asked in, and none at
/// all for a request without one. The cache keeps the upstream's, which another asker may fit.
fn fit_edns(response: &mut Message, request: &Message) {
    if let Some(answered) = response.edns() {
        let (size, dnssec_ok, version) = (
            answered.udp_size(),
            answered.dnssec_ok(),
            answered.edns_version(),
        );
        let asked = request.edns().map(Record::edns_version);
        if asked.is_none_or(|asked| asked < version) {
            response
                .additionals
                .retain(|record| record.rtype != TYPE_OPT);
            if asked.is_some() {
                let mut opt = Record::opt(size);
                if dnssec_ok {
                    opt.ttl |= 0x8000;
                }
                response.additionals.push(opt);
            }
        }
    }
}

/// `response`, cached for a question in another case, with the name as `question` writes it:
/// a resolver that varies the case checks it comes back.
fn in_case_of(response: &mut Message, question: &Question) {
    let records = (response.answers.iter_mut()).chain(response.authorities.iter_mut());
    for name in (response.questions.iter_mut().map(|asked| &mut asked.name))
        .chain(records.map(|record| &mut record.name))
    {
        if name.eq_ignore_case(&question.name) {
            *name = question.name.clone();
        }
    }
}

fn answer_of(key: &Key, tag: &str, response: &Message, expires: Option<Instant>) -> Vec<u8> {
    persist::answer_record(&Answer {
        tag: tag.to_string(),
        subnet: key.subnet,
        environment: key.environment,
        question: key.question.clone(),
        expires: expires.map(persist::wall),
        response: response.clone(),
    })
}

impl Snapshot for Client {
    /// The answers held, least recently used first, as they are to be put back.
    fn snapshot(&self) -> Vec<Vec<u8>> {
        let Some(cache) = &self.cache else {
            return Vec::new();
        };
        let cache = lock(cache);
        let now = Instant::now();
        let optimistic = self.optimistic.unwrap_or_default();
        cache
            .by_use()
            .into_iter()
            .filter(|(_, cached)| {
                cached
                    .expires
                    .is_none_or(|expires| now <= expires + optimistic)
            })
            .map(|(key, cached)| answer_of(key, &cached.tag, &cached.response, cached.expires))
            .collect()
    }
}

fn cached_addresses(
    id: usize,
    response: &Message,
    checker: Option<&(dyn Fn(&Message) -> bool + Send + Sync)>,
    stale: bool,
) -> Result<Vec<IpAddr>, Error> {
    if checker.is_some_and(|check| !check(response)) {
        log_records(id, "rejected", response);
        return Err(Error::Rejected { cached: true });
    }
    if stale {
        log_response(id, "optimistic", response, None);
    }
    match response.rcode() {
        RCODE_SUCCESS => Ok(response.addresses()),
        rcode => Err(Error::Rcode(rcode)),
    }
}

/// The addresses of both families, the preferred first; an error only when neither has any,
/// both errors joined as sing-box's task group joins them.
pub fn join_families(
    v4: Result<Vec<IpAddr>, Error>,
    v6: Result<Vec<IpAddr>, Error>,
    strategy: DomainStrategy,
) -> Result<Vec<IpAddr>, Error> {
    let errors: Vec<(&str, String)> = [("A", &v4), ("AAAA", &v6)]
        .iter()
        .filter_map(|(kind, result)| {
            result
                .as_ref()
                .err()
                .map(|error| (*kind, error.to_string()))
        })
        .collect();
    let (v4, v6) = (v4.unwrap_or_default(), v6.unwrap_or_default());
    if v4.is_empty() && v6.is_empty() {
        return match errors.as_slice() {
            [] => Ok(Vec::new()),
            [(kind, error)] => Err(Error::Failed(format!("{error} ({kind})"))),
            [(_, first), (_, second)] if first == second => {
                Err(Error::Failed(format!("{first} (A, AAAA)")))
            }
            _ => Err(Error::Failed(
                errors
                    .iter()
                    .map(|(kind, error)| format!("{kind}: {error}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            )),
        };
    }
    Ok(if strategy == DomainStrategy::PreferIPv6 {
        [v6, v4].concat()
    } else {
        [v4, v6].concat()
    })
}

async fn ask(server: &Server, request: &Message) -> Result<Message, String> {
    let mut response = server
        .transport
        .exchange(request)
        .await
        .map_err(|error| format!("dns/{server:?}: {error}"))?;
    strip_padding(&mut response);
    Ok(response)
}

fn strip_padding(response: &mut Message) {
    for record in response
        .additionals
        .iter_mut()
        .filter(|record| record.rtype == TYPE_OPT)
    {
        let options: Vec<(u16, Vec<u8>)> = record
            .options()
            .into_iter()
            .filter(|(code, _)| *code != OPTION_PADDING)
            .map(|(code, data)| (code, data.to_vec()))
            .collect();
        let borrowed: Vec<(u16, &[u8])> = options
            .iter()
            .map(|(code, data)| (*code, &data[..]))
            .collect();
        record.set_options(&borrowed);
    }
}

pub fn set_client_subnet(message: &Message, subnet: Subnet) -> Message {
    let mut message = message.clone();
    let option = subnet.option();
    match message.edns_mut() {
        Some(opt) => {
            let mut options: Vec<(u16, Vec<u8>)> = opt
                .options()
                .into_iter()
                .map(|(code, data)| (code, data.to_vec()))
                .collect();
            match options
                .iter_mut()
                .find(|(code, _)| *code == OPTION_CLIENT_SUBNET)
            {
                Some((_, data)) => *data = option,
                None => options.push((OPTION_CLIENT_SUBNET, option)),
            }
            let borrowed: Vec<(u16, &[u8])> = options
                .iter()
                .map(|(code, data)| (*code, &data[..]))
                .collect();
            opt.set_options(&borrowed);
        }
        None => {
            // miekg writes an OPT record it made up with a zero UDP size.
            let mut opt = Record::opt(0);
            opt.set_options(&[(OPTION_CLIENT_SUBNET, &option)]);
            message.additionals.push(opt);
        }
    }
    message
}

pub fn remove_client_subnet(message: &Message) -> Message {
    let mut message = message.clone();
    for opt in message
        .additionals
        .iter_mut()
        .filter(|record| record.rtype == TYPE_OPT)
    {
        let options: Vec<(u16, Vec<u8>)> = opt
            .options()
            .into_iter()
            .filter(|(code, _)| *code != OPTION_CLIENT_SUBNET)
            .map(|(code, data)| (code, data.to_vec()))
            .collect();
        let borrowed: Vec<(u16, &[u8])> = options
            .iter()
            .map(|(code, data)| (*code, &data[..]))
            .collect();
        opt.set_options(&borrowed);
    }
    message
}

/// The TTL to keep a response for: of a negative answer its SOA's, else the smallest record's.
/// How long a negative answer is kept at most: the three hours RFC 2308 suggests.
const MAX_NEGATIVE_TTL: u32 = 3 * 60 * 60;

fn time_to_live(response: &Message) -> u32 {
    if response.answers.is_empty() {
        let soa = response
            .authorities
            .iter()
            .find(|record| record.rtype == crate::message::TYPE_SOA && record.data.len() >= 4);
        if let Some(soa) = soa {
            let minimum = u32::from_be_bytes(
                soa.data[soa.data.len() - 4..]
                    .try_into()
                    .expect("four bytes"),
            );
            // RFC 2308 §5: a negative answer is not held for days on a server's say.
            return soa.ttl.min(minimum).min(MAX_NEGATIVE_TTL);
        }
    }
    let mut ttl = 0;
    for record in response.records().filter(|record| record.rtype != TYPE_OPT) {
        if ttl == 0 || (record.ttl > 0 && record.ttl < ttl) {
            ttl = record.ttl;
        }
    }
    ttl
}

pub fn normalize_ttl(response: &mut Message, ttl: u32) {
    for record in response
        .records_mut()
        .filter(|record| record.rtype != TYPE_OPT)
    {
        record.ttl = ttl;
    }
}

/// Drops the address hints of the family the strategy excludes and sets every TTL to one;
/// returns that TTL.
fn apply_response_options(
    question: &Question,
    response: &mut Message,
    options: &QueryOptions,
) -> u32 {
    if question.qtype == TYPE_HTTPS
        && matches!(
            options.strategy,
            DomainStrategy::IPv4Only | DomainStrategy::IPv6Only
        )
    {
        let excluded = if options.strategy == DomainStrategy::IPv4Only {
            6
        } else {
            4
        };
        for record in response
            .answers
            .iter_mut()
            .filter(|record| record.rtype == TYPE_HTTPS)
        {
            drop_hint(record, excluded);
        }
    }
    let ttl = options
        .rewrite_ttl
        .unwrap_or_else(|| time_to_live(response));
    normalize_ttl(response, ttl);
    ttl
}

/// The response without the addresses an HTTPS or SVCB answer carries: its `ipv4hint` and
/// `ipv6hint`, and A/AAAA records beside it. ALPN, port, ECH and the rest stay.
pub(crate) fn without_address_hints(mut response: Message) -> Message {
    for record in response
        .answers
        .iter_mut()
        .filter(|record| matches!(record.rtype, TYPE_HTTPS | TYPE_SVCB))
    {
        drop_hint(record, 4);
        drop_hint(record, 6);
    }
    for section in [&mut response.answers, &mut response.additionals] {
        section.retain(|record| !matches!(record.rtype, TYPE_A | TYPE_AAAA));
    }
    response
}

fn drop_hint(record: &mut Record, key: u16) {
    let data = &record.data;
    let Some(mut at) = data.get(2..).and_then(|rest| {
        let mut at = 0;
        loop {
            let length = usize::from(*rest.get(at)?);
            at += 1 + length;
            if length == 0 {
                return Some(2 + at);
            }
        }
    }) else {
        return;
    };
    let mut kept = data[..at].to_vec();
    while at + 4 <= data.len() {
        let length = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
        let Some(param) = data.get(at..at + 4 + length) else {
            return;
        };
        if u16::from_be_bytes([param[0], param[1]]) != key {
            kept.extend_from_slice(param);
        }
        at += 4 + length;
    }
    record.data = kept;
}

/// A record as sing-box logs it: miekg's text with tabs and comments squeezed out.
pub fn record_text(record: &Record) -> String {
    let text = record_string(record);
    let mut text = text
        .trim_start_matches(';')
        .replace(['\t', '\n'], " ")
        .replace(";; ", " ")
        .replace("; ", " ");
    while text.contains("  ") {
        text = text.replace("  ", " ");
    }
    text.trim().to_string()
}

fn type_name(rtype: u16) -> String {
    ours_api::options::DNSQueryType(rtype).to_string()
}

fn prefix(id: usize) -> String {
    if id == 0 {
        String::new()
    } else {
        format!("[{id}] ")
    }
}

fn log_records(id: usize, what: &str, response: &Message) {
    for record in &response.answers {
        info!(
            "{}{what} {} {}",
            prefix(id),
            type_name(record.rtype),
            record_text(record)
        );
    }
    // The SOA of a negative answer and the like are not what was asked: at info they read as
    // answers to a query for them.
    for record in response.authorities.iter().chain(&response.additionals) {
        debug!(
            "{}{what} (authority or additional) {} {}",
            prefix(id),
            type_name(record.rtype),
            record_text(record)
        );
    }
}

fn log_response(id: usize, what: &str, response: &Message, ttl: Option<u32>) {
    let Some(question) = response.questions.first() else {
        return;
    };
    let domain = question.name.domain();
    match ttl {
        Some(ttl) => debug!(
            "{}{what} {domain} {} {ttl}",
            prefix(id),
            rcode_name(response.rcode())
        ),
        None => debug!(
            "{}{what} {domain} {}",
            prefix(id),
            rcode_name(response.rcode())
        ),
    }
    log_records(id, what, response);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_negative_answer_is_kept_three_hours_at_most() {
        let mut soa = vec![0; 20];
        soa[16..].copy_from_slice(&86_400u32.to_be_bytes());
        let response = Message {
            authorities: vec![Record {
                name: crate::message::Name::root(),
                rtype: crate::message::TYPE_SOA,
                class: 1,
                ttl: 86_400,
                data: soa,
            }],
            ..Message::default()
        };
        assert_eq!(time_to_live(&response), MAX_NEGATIVE_TTL);
    }

    #[test]
    fn client_subnets_pack_as_miekg_packs_them() {
        let subnet = Subnet {
            addr: "198.51.100.77".parse().unwrap(),
            bits: 20,
        };
        assert_eq!(subnet.option(), [0, 1, 20, 0, 198, 51, 96]);
        assert_eq!(
            Subnet::parse(&subnet.option()),
            Some(Subnet {
                addr: "198.51.96.0".parse().unwrap(),
                bits: 20
            })
        );
        let v6 = Subnet {
            addr: "2001:db8::1".parse().unwrap(),
            bits: 56,
        };
        assert_eq!(v6.option(), [0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0]);
    }

    #[test]
    fn negative_answers_live_as_long_as_their_soa_says() {
        let mut response = Message::default();
        let soa_data = [&[0][..], &[0], &[0; 16], &300u32.to_be_bytes()].concat();
        response.authorities.push(Record {
            name: Default::default(),
            rtype: crate::message::TYPE_SOA,
            class: 1,
            ttl: 900,
            data: soa_data,
        });
        assert_eq!(time_to_live(&response), 300);
        response.authorities[0].ttl = 60;
        assert_eq!(time_to_live(&response), 60);
    }

    struct Silent;

    impl Transport for Silent {
        fn kind(&self) -> &'static str {
            "test"
        }

        fn tag(&self) -> &str {
            "test"
        }

        fn exchange<'a>(
            &'a self,
            _: &'a Message,
        ) -> ours_api::BoxFuture<'a, Result<Message, String>> {
            Box::pin(async { Err("silent".to_string()) })
        }
    }

    #[test]
    fn a_restored_answer_lives_no_longer_than_its_ttl() {
        let client = Client::new(ClientOptions {
            timeout: None,
            disable_cache: false,
            disable_expire: false,
            optimistic: None,
            cache_capacity: 0,
            client_subnet: None,
        });
        let server = Server::new(Arc::new(Silent));
        let question = Question::new(crate::message::Name::parse("a.example").unwrap(), TYPE_A);
        let response = response::addresses(1, &question, &[IpAddr::from([192, 0, 2, 1])], 60);
        let key = Key {
            question: question.clone(),
            server: server.id,
            subnet: None,
            environment: 0,
        };
        // As written by a run whose clock was a day ahead of this one's.
        #[expect(clippy::disallowed_methods, reason = "the record is by the wall clock")]
        let expires = std::time::SystemTime::now() + Duration::from_secs(86_400 + 60);
        let record = persist::answer_record(&Answer {
            tag: "test".to_string(),
            subnet: None,
            environment: 0,
            question,
            expires: Some(expires),
            response,
        });
        let servers = HashMap::from([("test".to_string(), server)]);
        client.restore(&[record], &servers, &|_| true);
        let Some(Found::Fresh(_, ttl)) = client.load(&key) else {
            panic!("the answer was not restored")
        };
        assert!(ttl <= 60, "restored with a TTL of {ttl} s");
    }

    #[test]
    fn the_least_recently_used_goes_first() {
        let key = |n: u8| Key {
            question: Question::new(Default::default(), u16::from(n)),
            server: 0,
            subnet: None,
            environment: 0,
        };
        let cached = || Cached {
            response: Message::default(),
            expires: None,
            tag: Arc::from(""),
        };
        let mut lru = Lru::new(2);
        lru.insert(key(1), cached());
        lru.insert(key(2), cached());
        assert!(lru.get(&key(1)).is_some());
        lru.insert(key(3), cached());
        assert!(lru.get(&key(2)).is_none(), "the oldest unused went");
        assert!(lru.get(&key(1)).is_some() && lru.get(&key(3)).is_some());
        // 1 is used after 3 now: 3 goes, though 1 was queued before it.
        assert!(lru.get(&key(1)).is_some());
        lru.insert(key(4), cached());
        assert!(lru.get(&key(3)).is_none(), "the least recently used went");
        assert!(lru.get(&key(1)).is_some() && lru.get(&key(4)).is_some());
    }
}
