//! Which shard serves an accepted connection: the least loaded one.
//!
//! The kernel spreads a reuseport group's connections over the shards by hash, and a few
//! connections opened together often land on one shard while another idles. Each shard publishes
//! how loaded it is as a penalty score, and the shard that accepted a connection hands it to a
//! clearly less loaded one before anything of the protocol has been read; from then on the
//! connection lives there until it closes.
//!
//! The score of a shard, lower is better: how busy its CPU has been over about a second, plus a
//! weight for each live connection that moved data lately or was placed there and has not started
//! relaying yet, a smaller one for each that idles, and one for each handed to it and not yet
//! picked up. The runtime samples the
//! CPU and advances the epochs (about a second each) a connection's activity is counted in; the
//! relays report activity, comparing their byte count once per pass.
//!
//! The driver of a multiplexed connection, an HTTP/2 session's, may also move after it started
//! ([`spawn_movable`]): its streams' relays and their outbound sockets stay where the connection
//! was accepted, and when that shard is saturated while another idles, the session (its TLS and
//! framing) goes there. A single heavy stream so takes two cores; with every shard busy, nothing
//! moves. Whether a stream will be heavy is not known when it opens, so the move waits until the
//! load is measured.

use ours_api::lock;
use ours_atomic64::AtomicU64;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::warn;

/// The CPU term of a fully busy shard.
pub const CPU_FULL: u32 = 1000;
/// A connection that moved data in this epoch or the one before, or was placed and has not started
/// relaying yet.
pub const ACTIVE: u64 = 200;
/// A connection that has not moved data for over an epoch.
pub const IDLE: u64 = 20;
/// A connection handed to the shard and not yet picked up.
pub const IN_FLIGHT: u64 = 200;
/// How much better than the others a shard must be to take a connection: within this margin
/// the shards count as equal, and the one chosen least recently gets it.
pub const HYSTERESIS: u64 = 100;
/// The least share of its shard's time, in thousandths, a movable task takes to be moved.
pub const MOVE_SHARE: u64 = 200;
/// The least CPU load of a shard, averaged or in its last sample, that a movable task leaves.
pub const MOVE_BUSY: u32 = 800;
/// How long a movable task measures its share before it considers moving.
const MOVE_WINDOW: Duration = Duration::from_millis(500);
/// With more shards than this, the accepting one is compared with two others picked at random.
const COMPARE_ALL: usize = 4;
/// Epoch slots kept: the current one, the one before, and one cleared ahead.
const EPOCHS: usize = 4;

/// Work handed to a shard: it runs there, in its runtime.
type Job = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Load {
    /// Busy fraction of the shard's CPU, in thousandths, averaged by the runtime.
    cpu: AtomicU32,
    /// The last sample of it, unaveraged: how busy the shard is now.
    sample: AtomicU32,
    relays: AtomicU32,
    /// Live relays that moved data in an epoch, by epoch slot.
    active: [AtomicU32; EPOCHS],
    /// Connections placed on the shard in an epoch, by epoch slot.
    fresh: [AtomicU32; EPOCHS],
    /// Connections placed on the shard that have not started a relay; only those placed in this
    /// epoch or the one before count, as some never relay.
    starting: AtomicU32,
    in_flight: AtomicU32,
    /// When a connection was last placed here, in placements: the least recent wins a tie.
    placed: AtomicU64,
}

/// The loads of a runtime's shards and the queues connections are handed over by.
pub struct Balancer {
    loads: Vec<Load>,
    queues: Vec<mpsc::UnboundedSender<Job>>,
    receivers: Mutex<Vec<Option<mpsc::UnboundedReceiver<Job>>>>,
    epoch: AtomicU32,
    placements: AtomicU64,
    /// Whether streams of a connection may be placed apart from it.
    spread: AtomicBool,
}

impl Balancer {
    pub fn new(shards: usize) -> Arc<Balancer> {
        let (queues, receivers) = (0..shards)
            .map(|_| mpsc::unbounded_channel())
            .map(|(sender, receiver)| (sender, Some(receiver)))
            .unzip();
        Arc::new(Balancer {
            loads: (0..shards).map(|_| Load::default()).collect(),
            queues,
            receivers: Mutex::new(receivers),
            epoch: AtomicU32::new(0),
            placements: AtomicU64::new(0),
            spread: AtomicBool::new(true),
        })
    }

    pub fn len(&self) -> usize {
        self.loads.len()
    }

    pub fn is_empty(&self) -> bool {
        self.loads.is_empty()
    }

    /// Makes the calling thread shard `index`: what it accepts is placed by this balancer, what
    /// it relays counts towards that shard. Returns what the shard runs to take the connections
    /// handed to it, until its runtime stops.
    pub fn enter(self: &Arc<Self>, index: usize) -> impl Future<Output = ()> + 'static {
        CURRENT.with(|current| *current.borrow_mut() = Some((Arc::clone(self), index)));
        let receiver = lock(&self.receivers).get_mut(index).and_then(Option::take);
        async move {
            let Some(mut receiver) = receiver else { return };
            while let Some(job) = receiver.recv().await {
                job();
            }
        }
    }

    /// Sets the averaged CPU term of `shard`, in thousandths of a busy CPU.
    pub fn set_cpu(&self, shard: usize, busy: u32) {
        self.loads[shard].cpu.store(busy.min(CPU_FULL), Relaxed);
    }

    /// Sets the last unaveraged CPU sample of `shard`, in thousandths of a busy CPU.
    pub fn set_sample(&self, shard: usize, busy: u32) {
        self.loads[shard].sample.store(busy.min(CPU_FULL), Relaxed);
    }

    /// Starts the next epoch, forgetting the activity of the one before the last.
    pub fn advance(&self) {
        let now = self.epoch.load(Relaxed);
        let next = now.wrapping_add(1);
        for load in &self.loads {
            let recent = load.fresh[now as usize % EPOCHS].load(Relaxed);
            load.starting.fetch_min(recent, Relaxed);
            load.active[next as usize % EPOCHS].store(0, Relaxed);
            load.fresh[next as usize % EPOCHS].store(0, Relaxed);
        }
        self.epoch.store(next, Relaxed);
    }

    /// The penalty of `shard`; lower is better.
    pub fn score(&self, shard: usize) -> u64 {
        self.score_with(shard, self.loads[shard].cpu.load(Relaxed))
    }

    /// [`score`](Self::score) with the CPU term of the last sample where it is higher: a shard
    /// that just got busy, as one that a heavy stream just started on, is so at once.
    fn score_now(&self, shard: usize) -> u64 {
        let load = &self.loads[shard];
        self.score_with(shard, load.cpu.load(Relaxed).max(load.sample.load(Relaxed)))
    }

    fn score_with(&self, shard: usize, cpu: u32) -> u64 {
        let load = &self.loads[shard];
        let epoch = self.epoch.load(Relaxed) as usize;
        let (now, before) = (epoch % EPOCHS, (epoch + EPOCHS - 1) % EPOCHS);
        let active = load.active[now]
            .load(Relaxed)
            .max(load.active[before].load(Relaxed));
        let fresh = load.fresh[now].load(Relaxed) + load.fresh[before].load(Relaxed);
        let busy = u64::from(active) + u64::from(load.starting.load(Relaxed).min(fresh));
        let idle = u64::from(load.relays.load(Relaxed).saturating_sub(active));
        u64::from(cpu)
            + ACTIVE * busy
            + IDLE * idle
            + IN_FLIGHT * u64::from(load.in_flight.load(Relaxed))
    }

    /// The shard to serve a connection accepted on `own`: the best of the compared ones, or, of
    /// those within [`HYSTERESIS`] of it, the one that got a connection least recently.
    pub fn choose(&self, own: usize) -> usize {
        let count = self.loads.len();
        if count < 2 || own >= count {
            return own;
        }
        let (candidates, compared) = self.candidates(own);
        let candidates = &candidates[..compared];
        let scores: Vec<u64> = candidates.iter().map(|&shard| self.score(shard)).collect();
        let best = scores.iter().copied().min().unwrap_or(0);
        let mut chosen = own;
        let mut oldest = u64::MAX;
        for (&shard, &score) in candidates.iter().zip(&scores) {
            if score > best + HYSTERESIS {
                continue;
            }
            let placed = self.loads[shard].placed.load(Relaxed);
            if placed < oldest || (placed == oldest && shard == own) {
                (chosen, oldest) = (shard, placed);
            }
        }
        chosen
    }

    /// Whether [`choose_away`](Self::choose_away) may move tasks.
    pub fn set_spread(&self, spread: bool) {
        self.spread.store(spread, Relaxed);
    }

    /// Where a task on `own` that took `share` thousandths of its time is to move, if anywhere:
    /// only off a nearly saturated shard, to the best of the compared ones, and only if that one
    /// would still be better than `own` by [`HYSTERESIS`] with the task's load added. Moving costs
    /// a wakeup across threads per exchange between the task and those it serves, which pays only
    /// when it brings a core that idles into play.
    ///
    /// A task away from `home`, where it started, goes back there as soon as `own` is saturated
    /// and `home` is not: the load that moved it away has gone, and at home it serves its streams
    /// without crossing threads.
    pub fn choose_away(&self, own: usize, home: usize, share: u64) -> Option<usize> {
        let count = self.loads.len();
        if count < 2 || own >= count || home >= count || !self.spread.load(Relaxed) {
            return None;
        }
        if share < MOVE_SHARE || !self.saturated(own) {
            return None;
        }
        if home != own && !self.saturated(home) {
            return Some(home);
        }
        let (candidates, compared) = self.candidates(own);
        let mut best = None;
        for &shard in &candidates[..compared] {
            if shard == own {
                continue;
            }
            let key = (
                self.score_now(shard),
                self.loads[shard].placed.load(Relaxed),
            );
            if best.is_none_or(|(_, best)| key < best) {
                best = Some((shard, key));
            }
        }
        let (target, (score, _)) = best?;
        (score + share.min(u64::from(CPU_FULL)) + HYSTERESIS < self.score_now(own))
            .then_some(target)
    }

    fn saturated(&self, shard: usize) -> bool {
        let load = &self.loads[shard];
        load.cpu.load(Relaxed).max(load.sample.load(Relaxed)) >= MOVE_BUSY
    }

    /// The shards compared for a placement from `own`: all of them up to [`COMPARE_ALL`], or
    /// `own` and two others picked at random.
    fn candidates(&self, own: usize) -> ([usize; COMPARE_ALL], usize) {
        let count = self.loads.len();
        let mut candidates = [own; COMPARE_ALL];
        let compared = if count <= COMPARE_ALL {
            for (slot, shard) in candidates.iter_mut().zip(0..count) {
                *slot = shard;
            }
            count
        } else {
            let first = (own + 1 + random(count - 1)) % count;
            let mut second = (own + 1 + random(count - 2)) % count;
            if second == first {
                second = (second + 1) % count;
                if second == own {
                    second = (second + 1) % count;
                }
            }
            candidates[1] = first;
            candidates[2] = second;
            3
        };
        (candidates, compared)
    }

    fn placed(&self, shard: usize) {
        let load = &self.loads[shard];
        load.fresh[self.epoch.load(Relaxed) as usize % EPOCHS].fetch_add(1, Relaxed);
        load.starting.fetch_add(1, Relaxed);
        load.placed
            .store(self.placements.fetch_add(1, Relaxed) + 1, Relaxed);
    }

    /// Runs `job` on shard `target`, counting it in flight there until it starts; on `own` when
    /// the target no longer takes work.
    fn hand(self: &Arc<Self>, own: usize, target: usize, job: Job) {
        self.loads[target].in_flight.fetch_add(1, Relaxed);
        let picked = InFlight(Arc::clone(self), target);
        let job: Job = Box::new(move || {
            drop(picked);
            job();
        });
        match self.queues[target].send(job) {
            Ok(()) => self.placed(target),
            Err(returned) => {
                self.placed(own);
                (returned.0)();
            }
        }
    }

    pub fn in_flight(&self, shard: usize) -> u32 {
        self.loads[shard].in_flight.load(Relaxed)
    }
}

struct InFlight(Arc<Balancer>, usize);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.loads[self.1].in_flight.fetch_sub(1, Relaxed);
    }
}

thread_local! {
    static CURRENT: RefCell<Option<(Arc<Balancer>, usize)>> = const { RefCell::new(None) };
    static SEED: Cell<u64> = const { Cell::new(0) };
}

fn current() -> Option<(Arc<Balancer>, usize)> {
    CURRENT.with(|current| current.borrow().clone())
}

/// A number below `bound`, from a generator of the calling thread.
fn random(bound: usize) -> usize {
    SEED.with(|seed| {
        let mut x = seed.get();
        if x == 0 {
            x = (seed as *const Cell<u64> as u64) | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        seed.set(x);
        (x % bound.max(1) as u64) as usize
    })
}

/// Serves `task` on the least loaded shard. A task that is to accept a QUIC connection moves its
/// driver there: quinn drives a connection where it is accepted.
pub fn spawn<T: Future<Output = ()> + Send + 'static>(task: T) {
    let task = ours_api::panic::isolate(task);
    let Some((balancer, own)) = current() else {
        ours_api::task::spawn(task);
        return;
    };
    let target = balancer.choose(own);
    if target == own {
        balancer.placed(own);
        ours_api::task::spawn(task);
        return;
    }
    balancer.hand(
        own,
        target,
        Box::new(move || drop(ours_api::task::spawn(task))),
    );
}

/// Serves an accepted connection with `serve` on the least loaded shard, to call before anything
/// was read from it: the connection moves to that shard's reactor.
pub fn spawn_accepted<S, T>(stream: TcpStream, serve: S)
where
    S: FnOnce(TcpStream) -> T + Send + 'static,
    T: Future<Output = ()> + Send + 'static,
{
    let Some((balancer, own)) = current() else {
        ours_api::task::spawn(ours_api::panic::isolate(serve(stream)));
        return;
    };
    let target = balancer.choose(own);
    if target == own {
        balancer.placed(own);
        ours_api::task::spawn(ours_api::panic::isolate(serve(stream)));
        return;
    }
    let stream = match stream.into_std() {
        Ok(stream) => stream,
        Err(error) => return warn!("hand a connection to shard {target}: {error}"),
    };
    balancer.hand(
        own,
        target,
        Box::new(move || match TcpStream::from_std(stream) {
            Ok(stream) => drop(ours_api::task::spawn(ours_api::panic::isolate(serve(
                stream,
            )))),
            Err(error) => warn!("take over a connection: {error}"),
        }),
    );
}

/// Runs `task`, a connection's driver that others on this shard exchange data with, here; once
/// it is measured taking a fair share of a saturated shard while another idles, it moves there
/// ([`Balancer::choose_away`]). Its sockets stay with the reactor they were opened on, which then
/// wakes it across threads. Off the shards it is plain `tokio::spawn`.
#[expect(
    clippy::disallowed_methods,
    reason = "a moving task is its own future type, isolated inside, and moves by being spawned anew"
)]
pub fn spawn_movable<T: Future<Output = ()> + Send + 'static>(task: T) {
    tokio::spawn(Moving(Some(Movable::new(
        Box::pin(ours_api::panic::isolate(task)),
        here(),
    ))));
}

/// A task that keeps account of its share of the thread's time to be moved by.
struct Movable {
    task: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// The shard it started on.
    home: Option<usize>,
    since: Instant,
    busy: Duration,
}

impl Movable {
    fn new(task: Pin<Box<dyn Future<Output = ()> + Send>>, home: Option<usize>) -> Movable {
        Movable {
            task,
            home,
            since: Instant::now(),
            busy: Duration::ZERO,
        }
    }
}

/// The task slot of a movable task: empty once it moved.
struct Moving(Option<Movable>);

impl Future for Moving {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let Some(movable) = &mut this.0 else {
            return Poll::Ready(());
        };
        let started = Instant::now();
        if movable.task.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        let now = Instant::now();
        movable.busy += now - started;
        let window = now - movable.since;
        if window < MOVE_WINDOW {
            return Poll::Pending;
        }
        let share = (movable.busy.as_nanos() * 1000 / window.as_nanos()) as u64;
        (movable.since, movable.busy) = (now, Duration::ZERO);
        let Some((balancer, own)) = current() else {
            return Poll::Pending;
        };
        let home = *movable.home.get_or_insert(own);
        let Some(target) = balancer.choose_away(own, home, share) else {
            return Poll::Pending;
        };
        // Moved between polls: its first poll there hands what it waits on the new task's waker.
        let Movable { task, home, .. } = this.0.take().expect("a task");
        #[expect(
            clippy::disallowed_methods,
            reason = "the task moves as it was spawned, isolated inside"
        )]
        let respawn = move || drop(tokio::spawn(Moving(Some(Movable::new(task, home)))));
        balancer.hand(own, target, Box::new(respawn));
        Poll::Ready(())
    }
}

/// The shard the calling thread serves, if it is one.
pub fn here() -> Option<usize> {
    current().map(|(_, index)| index)
}

/// Runs `task`, a connection's, on `shard`, where what it serves lives, or here if that is this
/// shard, none, or one that no longer takes work.
pub fn spawn_at<T: Future<Output = ()> + Send + 'static>(shard: Option<usize>, task: T) {
    let task = ours_api::panic::isolate(task);
    match (current(), shard) {
        (Some((balancer, own)), Some(target)) if target != own && target < balancer.len() => {
            balancer.hand(
                own,
                target,
                Box::new(move || drop(ours_api::task::spawn(task))),
            );
        }
        _ => drop(ours_api::task::spawn(task)),
    }
}

/// What a relay reports of itself to the shard it runs on: that it is there, and in which epochs
/// it moved data.
pub struct Activity {
    shard: Option<(Arc<Balancer>, usize)>,
    seen: u64,
    /// The last two epochs the relay was counted active in.
    marked: [u32; 2],
}

impl Activity {
    /// A relay on the current shard, if this thread is one.
    pub fn here() -> Activity {
        let shard = current();
        if let Some((balancer, index)) = &shard {
            let load = &balancer.loads[*index];
            load.relays.fetch_add(1, Relaxed);
            let _ = load
                .starting
                .try_update(Relaxed, Relaxed, |starting| starting.checked_sub(1));
        }
        Activity {
            shard,
            seen: 0,
            marked: [u32::MAX; 2],
        }
    }

    /// Reports the bytes moved so far: the first change in an epoch counts the relay active in it.
    #[inline]
    pub fn moved(&mut self, total: u64) {
        if total != self.seen {
            self.seen = total;
            self.touch();
        }
    }

    fn touch(&mut self) {
        let Some((balancer, index)) = &self.shard else {
            return;
        };
        let epoch = balancer.epoch.load(Relaxed);
        if epoch != self.marked[0] {
            self.marked = [epoch, self.marked[0]];
            balancer.loads[*index].active[epoch as usize % EPOCHS].fetch_add(1, Relaxed);
        }
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        let Some((balancer, index)) = &self.shard else {
            return;
        };
        let load = &balancer.loads[*index];
        load.relays.fetch_sub(1, Relaxed);
        // A closed relay stops counting as active in the epochs that still count: their slots
        // are cleared only two epochs later.
        let now = balancer.epoch.load(Relaxed);
        for marked in self.marked {
            if marked == now || marked == now.wrapping_sub(1) {
                let _ =
                    load.active[marked as usize % EPOCHS]
                        .try_update(Relaxed, Relaxed, |active| active.checked_sub(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(balancer: &Arc<Balancer>, index: usize) {
        CURRENT.with(|current| *current.borrow_mut() = Some((Arc::clone(balancer), index)));
    }

    #[test]
    fn score_weighs_cpu_activity_idleness_and_flight() {
        let balancer = Balancer::new(2);
        assert_eq!(balancer.score(0), 0);
        balancer.set_cpu(0, 300);
        assert_eq!(balancer.score(0), 300);
        balancer.set_cpu(0, 5000);
        assert_eq!(balancer.score(0), u64::from(CPU_FULL));
        balancer.set_cpu(0, 0);

        on(&balancer, 0);
        let mut busy = Activity::here();
        let idle = Activity::here();
        assert_eq!(balancer.score(0), 2 * IDLE, "two relays that moved nothing");
        busy.moved(10);
        busy.moved(20);
        assert_eq!(
            balancer.score(0),
            ACTIVE + IDLE,
            "one active relay counted once per epoch"
        );
        balancer.advance();
        assert_eq!(
            balancer.score(0),
            ACTIVE + IDLE,
            "activity of the epoch before still counts"
        );
        balancer.advance();
        assert_eq!(
            balancer.score(0),
            2 * IDLE,
            "two epochs later the relay idles"
        );
        busy.moved(20);
        assert_eq!(balancer.score(0), 2 * IDLE, "no bytes, no activity");
        busy.moved(30);
        assert_eq!(balancer.score(0), ACTIVE + IDLE);
        balancer.advance();
        assert_eq!(balancer.score(0), ACTIVE + IDLE);
        drop((busy, idle));
        assert_eq!(
            balancer.score(0),
            0,
            "closed relays count no more, active or not"
        );
        assert_eq!(balancer.score(1), 0);
    }

    #[test]
    fn a_placed_connection_counts_as_active_until_it_moves_data() {
        let balancer = Balancer::new(2);
        on(&balancer, 0);
        balancer.placed(0);
        assert_eq!(balancer.score(0), ACTIVE);
        let mut relay = Activity::here();
        assert_eq!(
            balancer.score(0),
            IDLE,
            "relaying, it is no longer starting"
        );
        relay.moved(1);
        assert_eq!(
            balancer.score(0),
            ACTIVE,
            "placed and active is one connection"
        );
        balancer.advance();
        balancer.advance();
        assert_eq!(balancer.score(0), IDLE);
        drop(relay);
        balancer.placed(0);
        balancer.placed(0);
        assert_eq!(balancer.score(0), 2 * ACTIVE);
        balancer.advance();
        assert_eq!(balancer.score(0), 2 * ACTIVE, "placed in the epoch before");
        balancer.advance();
        assert_eq!(
            balancer.score(0),
            0,
            "never relayed: forgotten after two epochs"
        );
    }

    #[test]
    fn hysteresis_keeps_a_close_shard_and_deals_ties_in_turn() {
        let balancer = Balancer::new(2);
        balancer.set_cpu(0, 400);
        balancer.set_cpu(1, 400 - HYSTERESIS as u32);
        // Within the margin: the shard placed on least recently, here the accepting one on a tie.
        assert_eq!(balancer.choose(0), 0);
        assert_eq!(balancer.choose(1), 1);
        balancer.placed(0);
        assert_eq!(balancer.choose(0), 1, "the placement made 0 clearly worse");
        balancer.placed(1);
        assert_eq!(balancer.score(0) - balancer.score(1), HYSTERESIS);
        assert_eq!(
            balancer.choose(1),
            0,
            "within the margin, 0 has waited longer"
        );
        balancer.set_cpu(1, 0);
        balancer.placed(1);
        assert!(balancer.score(0) > balancer.score(1) + HYSTERESIS);
        assert_eq!(
            balancer.choose(0),
            1,
            "clearly better wins even if it was just chosen"
        );
        assert_eq!(balancer.choose(1), 1);
    }

    #[test]
    fn a_burst_with_an_idle_control_connection_splits_the_data_evenly() {
        // iperf: a control connection, then four data connections, accepted on any shard.
        let balancer = Balancer::new(2);
        let mut shards = Vec::new();
        for own in [0, 0, 1, 1, 0] {
            let target = balancer.choose(own);
            balancer.placed(target);
            shards.push(target);
        }
        let control = shards[0];
        let data_with_control = shards[1..]
            .iter()
            .filter(|&&shard| shard == control)
            .count();
        assert_eq!(data_with_control, 2, "placements {shards:?}");
    }

    #[test]
    fn closed_connections_do_not_tilt_the_next_burst() {
        // Short connections just closed, more of them on shard 0; then four iperf clients open
        // their control connections and, a round trip later, their data connections.
        let balancer = Balancer::new(2);
        for (shard, count) in [(0, 5), (1, 3)] {
            on(&balancer, shard);
            let relays: Vec<Activity> = (0..count)
                .map(|_| {
                    let mut relay = Activity::here();
                    relay.moved(1);
                    relay
                })
                .collect();
            drop(relays);
        }
        let mut shards = Vec::new();
        for own in [1, 1, 0, 0, 1, 0, 1, 0] {
            let target = balancer.choose(own);
            balancer.placed(target);
            shards.push(target);
        }
        let data_on_0 = shards[4..].iter().filter(|&&shard| shard == 0).count();
        assert_eq!(data_on_0, 2, "placements {shards:?}");
    }

    #[test]
    fn more_shards_than_compared_still_finds_an_idle_one_eventually() {
        let balancer = Balancer::new(8);
        for shard in 1..8 {
            balancer.set_cpu(shard, CPU_FULL);
        }
        balancer.set_cpu(5, 0);
        let mut found = false;
        for _ in 0..64 {
            let target = balancer.choose(0);
            assert!(target == 0 || target == 5, "chose a busy shard {target}");
            found |= target == 5;
            // Shard 0 gets as busy as the rest, so only 5 is better than it.
            balancer.set_cpu(0, CPU_FULL);
        }
        assert!(found);
    }

    #[test]
    fn a_task_moves_only_off_a_saturated_shard_to_one_with_room_for_it() {
        let balancer = Balancer::new(2);
        balancer.set_cpu(0, 1000);
        assert_eq!(
            balancer.choose_away(0, 0, 400),
            Some(1),
            "saturated, the other idles"
        );
        assert_eq!(
            balancer.choose_away(0, 0, 100),
            None,
            "too small a share to matter"
        );
        assert_eq!(
            balancer.choose_away(1, 1, 400),
            None,
            "an idle shard keeps its tasks"
        );
        balancer.set_cpu(1, 600);
        assert_eq!(
            balancer.choose_away(0, 0, 400),
            None,
            "no room for it there"
        );
        balancer.set_cpu(1, 300);
        assert_eq!(balancer.choose_away(0, 0, 400), Some(1));
        balancer.set_cpu(0, 700);
        assert_eq!(balancer.choose_away(0, 0, 400), None, "not saturated");
        balancer.set_cpu(0, 1000);
        balancer.set_cpu(0, 300);
        balancer.set_cpu(1, 0);
        balancer.set_sample(0, 1000);
        assert_eq!(
            balancer.choose_away(0, 0, 400),
            Some(1),
            "saturated in the last sample"
        );
        balancer.set_sample(1, 900);
        assert_eq!(
            balancer.choose_away(0, 0, 400),
            None,
            "the other just got busy"
        );
        balancer.set_cpu(0, 1000);
        balancer.set_spread(false);
        assert_eq!(balancer.choose_away(0, 0, 400), None, "moving off");
        assert_eq!(Balancer::new(1).choose_away(0, 0, 900), None);
    }

    #[test]
    fn a_moved_task_goes_home_once_its_shard_is_saturated_and_home_is_not() {
        let balancer = Balancer::new(3);
        balancer.set_cpu(1, 1000);
        balancer.set_cpu(0, 500);
        assert_eq!(balancer.choose_away(1, 0, 400), Some(0));
        balancer.set_cpu(0, 900);
        balancer.set_cpu(2, 0);
        assert_eq!(
            balancer.choose_away(1, 0, 400),
            Some(2),
            "home is saturated too"
        );
        balancer.set_cpu(1, 600);
        assert_eq!(
            balancer.choose_away(1, 0, 400),
            None,
            "not saturated where it is"
        );
    }

    #[test]
    fn busy_shards_keep_their_tasks() {
        let balancer = Balancer::new(8);
        for shard in 0..8 {
            balancer.set_cpu(shard, 850 + 20 * shard as u32);
            for _ in 0..shard % 3 {
                balancer.placed(shard);
            }
        }
        for own in 0..8 {
            for _ in 0..16 {
                assert_eq!(
                    balancer.choose_away(own, own, 500),
                    None,
                    "shard {own} scores {}",
                    balancer.score(own)
                );
            }
        }
    }

    #[tokio::test]
    async fn a_handed_job_is_in_flight_until_the_target_runs_it() {
        let balancer = Balancer::new(2);
        let serve_one = balancer.enter(1);
        on(&balancer, 0);
        let (ran, mut done) = mpsc::unbounded_channel();
        balancer.hand(
            0,
            1,
            Box::new(move || {
                let _ = ran.send(());
            }),
        );
        assert_eq!(balancer.in_flight(1), 1);
        assert!(balancer.score(1) >= IN_FLIGHT);
        let serving = ours_api::task::spawn(serve_one);
        done.recv().await.unwrap();
        assert_eq!(balancer.in_flight(1), 0);
        serving.abort();
    }

    #[tokio::test]
    async fn a_shard_that_stopped_leaves_the_job_to_the_accepting_one() {
        let balancer = Balancer::new(2);
        drop(balancer.enter(1));
        on(&balancer, 0);
        let ran = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&ran);
        balancer.hand(
            0,
            1,
            Box::new(move || {
                counter.fetch_add(1, Relaxed);
            }),
        );
        assert_eq!(ran.load(Relaxed), 1, "ran in place");
        assert_eq!(balancer.in_flight(1), 0);
        assert_eq!(balancer.score(0), ACTIVE, "counted where it ran");
        assert_eq!(balancer.score(1), 0);
    }
}
