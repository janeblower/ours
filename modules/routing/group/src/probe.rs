//! One process-wide scheduler and I/O runtime. It survives group reloads so warmed mux
//! sessions remain driven while connections elsewhere in the process still use them.
use super::{Delays, Health, Inner, Ranking};
use ours_api::{lock, read, write};
use std::{
    sync::{Arc, Mutex, Weak, atomic::Ordering},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    task::JoinSet,
};
const TIMEOUT: Duration = Duration::from_secs(15);
/// How soon an order that found no member answering probes again, rather than after its interval.
const EMPTY_RETRY: Duration = Duration::from_secs(5);
type Reply = oneshot::Sender<Result<Delays, String>>;
enum Command {
    Register(Weak<Inner>),
    Check(Weak<Inner>, Reply),
    Wake,
}
pub(crate) struct Prober {
    tx: mpsc::UnboundedSender<Command>,
    _thread: std::thread::JoinHandle<()>,
}
impl Prober {
    /// The process's prober, started by the first group that asks; a start that failed (no
    /// thread to be had) is tried again by the next, not remembered until a restart.
    pub fn get() -> Result<Arc<Self>, String> {
        static PROCESS: Mutex<Option<Arc<Prober>>> = Mutex::new(None);
        let mut process = ours_api::lock(&PROCESS);
        if let Some(prober) = &*process {
            return Ok(Arc::clone(prober));
        }
        let prober = Self::create()?;
        *process = Some(Arc::clone(&prober));
        Ok(prober)
    }
    fn create() -> Result<Arc<Self>, String> {
        let (tx, rx) = mpsc::unbounded_channel();
        let (ready, received) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("outbound-prober".into())
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => {
                        let _ = ready.send(Ok(()));
                        runtime.block_on(run(rx));
                    }
                    Err(error) => {
                        let _ = ready.send(Err(format!("start outbound prober runtime: {error}")));
                    }
                }
            })
            .map_err(|e| format!("start outbound prober: {e}"))?;
        received
            .recv()
            .map_err(|_| "outbound prober stopped at startup".to_string())??;
        Ok(Arc::new(Self {
            tx,
            _thread: thread,
        }))
    }
    pub fn register(&self, group: Weak<Inner>) {
        let _ = self.tx.send(Command::Register(group));
    }
    pub fn wake(&self) {
        let _ = self.tx.send(Command::Wake);
    }
    pub async fn check(&self, group: Weak<Inner>) -> Result<Delays, String> {
        let (answer, answered) = oneshot::channel();
        self.tx
            .send(Command::Check(group, answer))
            .map_err(|_| "outbound prober stopped")?;
        answered
            .await
            .map_err(|_| "outbound prober stopped".to_string())?
    }
}
fn launch(inner: Arc<Inner>, jobs: &mut JoinSet<()>, slots: &Arc<Semaphore>) {
    if inner
        .probing
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let mut guard = Checked {
        inner: Arc::clone(&inner),
        finished: false,
    };
    let slots = Arc::clone(slots);
    ours_api::task::spawn_in(jobs, async move {
        let result = check(&inner, slots).await;
        guard.finish(result);
    });
}
struct Checked {
    inner: Arc<Inner>,
    finished: bool,
}
impl Checked {
    #[expect(
        clippy::disallowed_methods,
        reason = "shown beside the times other modules take from the host"
    )]
    fn finish(&mut self, result: Result<Delays, String>) {
        lock(&self.inner.pending).clear();
        if result.is_ok() {
            *lock(&self.inner.probed) = Some(SystemTime::now());
        }
        let replies = {
            let mut replies = lock(&self.inner.waiters);
            let mut interval = self.inner.test.as_ref().map_or(
                Duration::from_secs(ours_config::defaults::GROUP_TEST_INTERVAL_SECS),
                |t| t.interval,
            );
            if self.inner.is_ordered() && read(&self.inner.selected).tcp.is_empty() {
                interval = interval.min(EMPTY_RETRY);
            }
            *lock(&self.inner.next) = Instant::now() + interval;
            self.inner.probing.store(false, Ordering::Release);
            self.finished = true;
            std::mem::take(&mut *replies)
        };
        for reply in replies {
            let _ = reply.send(result.clone());
        }
    }
}
impl Drop for Checked {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(Err("URL test cancelled".into()));
        }
    }
}
async fn run(mut commands: mpsc::UnboundedReceiver<Command>) {
    let mut groups: Vec<Weak<Inner>> = Vec::new();
    let mut jobs = JoinSet::new();
    let slots = Arc::new(Semaphore::new(10));
    loop {
        groups.retain(|g| {
            g.upgrade()
                .is_some_and(|group| group.active.load(Ordering::Acquire))
        });
        let now = Instant::now();
        let mut next = now + Duration::from_secs(3600);
        for group in groups.iter().filter_map(Weak::upgrade) {
            if !group.active.load(Ordering::Acquire) || group.probing.load(Ordering::Acquire) {
                continue;
            }
            let Some(test) = &group.test else { continue };
            if lock(&group.last_active).elapsed() > test.idle {
                continue;
            }
            next = next.min(*lock(&group.next));
        }
        tokio::select! {
            command=commands.recv()=>match command {
                Some(Command::Register(group))=>{if !groups.iter().any(|g|g.ptr_eq(&group)) {groups.push(group);}}
                Some(Command::Check(group,reply))=>{
                    let Some(group)=group.upgrade().filter(|g|g.active.load(Ordering::Acquire)) else {let _=reply.send(Err("URL-test group is closed".into()));continue};
                    group.touch();
                    {lock(&group.waiters).push(reply);}
                    launch(group,&mut jobs,&slots);
                }
                Some(Command::Wake)=>{},None=>break,
            },
            _=tokio::time::sleep_until(tokio::time::Instant::from_std(next))=>{
                for group in groups.iter().filter_map(Weak::upgrade) {
                    if !group.active.load(Ordering::Acquire) {continue;}
                    let Some(test)=&group.test else {continue};
                    if lock(&group.last_active).elapsed()>test.idle {continue;}
                    if *lock(&group.next)<=Instant::now() {launch(group,&mut jobs,&slots);}
                }
            },
            Some(result)=jobs.join_next(),if !jobs.is_empty()=>{if let Err(error)=result {tracing::warn!("URL test worker: {error}");}},
        }
    }
}
async fn measure(
    outbound: Arc<dyn ours_api::Outbound>,
    url: ours_http::Url,
    tls: ours_tls_options::Tls,
) -> Result<u16, String> {
    let multiplex = outbound.multiplex();
    let client = ours_http::Client::with_outbound(
        ours_http::Options {
            version: ours_http::Version::Http1,
            max_body_size: 0,
            ..Default::default()
        },
        &tls,
        outbound,
    )
    .map_err(|e| e.to_string())?;
    let request = ours_http::RequestHead::new(http::Method::HEAD, url);
    if multiplex {
        let _ = client.send(&request).await.map_err(|e| e.to_string())?;
    }
    let start = Instant::now();
    let _response = client.send(&request).await.map_err(|e| e.to_string())?;
    Ok(start.elapsed().as_millis().min(u128::from(u16::MAX)) as u16)
}
async fn check(inner: &Arc<Inner>, slots: Arc<Semaphore>) -> Result<Delays, String> {
    let url = match &inner.test {
        Some(test) => test.url.clone(),
        None => ours_http::Url::parse(ours_config::defaults::GROUP_TEST_URL)?,
    };
    if url.https {
        inner.tls.require_available()?;
    }
    let mut stopped = inner.stop.subscribe();
    if *stopped.borrow() {
        return Err("URL-test group is closed".into());
    }
    *lock(&inner.pending) = inner.tags.clone();
    let work = async {
        let mut pending = inner.tags.iter();
        let mut jobs = JoinSet::new();
        let mut results = Delays::new();
        loop {
            while jobs.len() < 10 {
                let Some(tag) = pending.next() else { break };
                let tag = tag.clone();
                let outbound = inner
                    .member(&tag)
                    .filter(|o| o.supports(ours_api::Network::Tcp));
                let slots = Arc::clone(&slots);
                let url = url.clone();
                let tls = inner.tls.clone();
                ours_api::task::spawn_in(&mut jobs, async move {
                    let delay = if let Some(outbound) = outbound {
                        let _permit = slots.acquire_owned().await.ok();
                        tokio::time::timeout(TIMEOUT, measure(outbound, url, tls))
                            .await
                            .ok()
                            .and_then(Result::ok)
                    } else {
                        None
                    };
                    (tag, delay)
                });
            }
            let Some(result) = jobs.join_next().await else {
                break;
            };
            if let Ok((tag, delay)) = result {
                // One silent member must not hide what the others answered.
                lock(&inner.delays).insert(tag.clone(), delay);
                lock(&inner.pending).retain(|waiting| *waiting != tag);
                results.insert(tag, delay);
            }
        }
        results
    };
    let results = tokio::select! {results=work=>results,_=stopped.changed()=>return Err("URL-test group closed".into())};
    let mut selected = write(&inner.selected);
    if !inner.active.load(Ordering::Acquire) {
        return Err("URL-test group closed".into());
    }
    let Some(test) = &inner.test else {
        *lock(&inner.delays) = results.clone();
        return Ok(results);
    };
    let mut health = lock(&inner.health);
    let kept = match test.ranking {
        Ranking::Stable { samples, .. } => samples,
        _ => 1,
    };
    for tag in &inner.tags {
        let state = health.entry(tag.clone()).or_default();
        let delay = results.get(tag).copied().flatten();
        state.history.push_back(delay);
        while state.history.len() > kept {
            state.history.pop_front();
        }
        if delay.is_some() {
            state.successes = state.successes.saturating_add(1).min(test.recovery);
        } else {
            state.failed = true;
            state.successes = 0;
        }
    }
    let choose = |network, current: &[String]| -> Vec<String> {
        let supported = |tag: &str| inner.member(tag).is_some_and(|o| o.supports(network));
        let mut ranked: Vec<(u32, usize, &String)> = inner
            .tags
            .iter()
            .enumerate()
            .filter(|(_, tag)| supported(tag))
            .filter_map(|(index, tag)| {
                let state = health.get(tag)?;
                if state.successes < if state.failed { test.recovery } else { 1 } {
                    return None;
                }
                let score = score(state, test.ranking, index)?;
                // A member already chosen keeps its place against one sooner by less than this.
                let held = if test.ranking != Ranking::Order && current.contains(tag) {
                    u32::from(test.tolerance)
                } else {
                    0
                };
                Some((score.saturating_sub(held), index, tag))
            })
            .collect();
        ranked.sort();
        let mut chosen: Vec<String> = ranked
            .into_iter()
            .take(test.pick)
            .map(|(_, _, tag)| tag.clone())
            .collect();
        if chosen.is_empty() && test.ranking == Ranking::Order {
            // The recovery streak keeps a member from taking traffic back from a working one;
            // with none working, whatever answered now is better than nothing.
            let answered = |tag: &&String| {
                health
                    .get(*tag)
                    .is_some_and(|state| state.history.back().copied().flatten().is_some())
            };
            chosen.extend(
                inner
                    .tags
                    .iter()
                    .filter(|tag| supported(tag))
                    .filter(answered)
                    .take(test.pick)
                    .cloned(),
            );
        }
        if chosen.is_empty() && test.ranking != Ranking::Order {
            chosen.extend(inner.tags.iter().find(|tag| supported(tag)).cloned());
        }
        chosen
    };
    let tcp = choose(ours_api::Network::Tcp, &selected.tcp);
    let udp = choose(ours_api::Network::Udp, &selected.udp);
    let same = |old: &[String], new: &[String]| {
        old.len() == new.len() && new.iter().all(|tag| old.contains(tag))
    };
    let changed = !same(&selected.tcp, &tcp) || !same(&selected.udp, &udp);
    selected.tcp = tcp;
    selected.udp = udp;
    if changed && inner.interrupt {
        inner.epoch.switch();
    }
    *lock(&inner.delays) = results.clone();
    Ok(results)
}

/// What a member is ranked by, the lower the better; none for one the ranking leaves out.
fn score(state: &Health, ranking: Ranking, index: usize) -> Option<u32> {
    match ranking {
        Ranking::Order => Some(index as u32),
        Ranking::Delay => state.history.back().copied().flatten().map(u32::from),
        Ranking::Stable { max_failures, .. } => {
            let answered: Vec<f64> = state
                .history
                .iter()
                .flatten()
                .map(|delay| f64::from(*delay))
                .collect();
            let failed = state.history.len() - answered.len();
            if answered.is_empty() || failed * 100 > usize::from(max_failures) * state.history.len()
            {
                return None;
            }
            let mean = answered.iter().sum::<f64>() / answered.len() as f64;
            let deviation = (answered
                .iter()
                .map(|delay| (delay - mean).powi(2))
                .sum::<f64>()
                / answered.len() as f64)
                .sqrt();
            Some((mean + deviation) as u32)
        }
    }
}
