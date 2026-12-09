//! One single-threaded runtime per shard.
//!
//! Each shard is a thread with a tokio runtime of its own, pinned to a CPU or let run on a set of
//! them. Inbounds open a listening socket per shard in one reuseport group, and the shard that
//! accepts a connection keeps it or hands it to a less loaded one (`ours_runtime::balance`) before
//! serving it. A connection then lives on one shard from accept to close instead of bouncing
//! between cores as with a work-stealing pool, where the kernel's socket locks are fought over.
//!
//! The kernel could instead hand each socket what arrived on its CPU (`SO_INCOMING_CPU`), keeping
//! packet processing and relaying on one core; but without several NIC queues or RPS everything
//! arrives on one CPU, and so would land on one shard.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tokio::runtime::Handle;

use ours_config::options::{CpuAffinity, Cpus, RuntimeOptions, StreamPlacement, Zerocopy};
use ours_runtime::balance::{Balancer, CPU_FULL};
use tokio::sync::oneshot;
use tracing::warn;

pub use ours_api::shard::{Handover, Plane, ShardInfo, Sockets};

/// How often the CPU load of the shards is sampled.
const TICK: Duration = Duration::from_millis(250);
/// Samples per epoch of connection activity.
const TICKS_PER_EPOCH: u32 = 4;
/// The weight of a new sample in the CPU average, as a divisor: about a second at four a second.
const SMOOTHING: u32 = 4;
/// How often the buffer caches hand back what went unused since the last time.
const TRIM: Duration = Duration::from_secs(1);

/// Where the shards run, and the memory budgets of the `runtime` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The CPUs the shards may use; empty for no affinity at all.
    pub cpus: Vec<usize>,
    pub affinity: CpuAffinity,
    pub shards: usize,
    pub streams: StreamPlacement,
    pub zerocopy: Zerocopy,
}

impl Layout {
    /// A shard pinned to each of `cpus`, or a single unpinned one when there are none.
    pub fn pinned(cpus: &[usize]) -> Layout {
        Layout {
            cpus: cpus.to_vec(),
            affinity: CpuAffinity::Pin,
            shards: cpus.len().max(1),
            streams: StreamPlacement::default(),
            zerocopy: Zerocopy::default(),
        }
    }

    /// The `runtime` section applied to the CPUs the process may run on, `allowed`, and to
    /// `parallelism`, as many CPUs as its cgroup's quota lets it use at once.
    pub fn of(
        options: &RuntimeOptions,
        allowed: &[usize],
        parallelism: usize,
    ) -> Result<Layout, String> {
        let cpus = match &options.cpus {
            Cpus::Auto => allowed.to_vec(),
            Cpus::List(cpus) => {
                if let Some(cpu) = cpus.iter().find(|cpu| !allowed.contains(cpu)) {
                    return Err(format!(
                        "runtime.cpus: CPU {cpu} is not among those the process may run on ({})",
                        list(allowed)
                    ));
                }
                cpus.clone()
            }
        };
        let shards = match options.shards {
            // Shards past the quota run no more work: they spend it in bursts that stall every
            // shard together for the rest of each period.
            0 => cpus.len().min(parallelism).max(1),
            shards => shards as usize,
        };
        Ok(Layout {
            cpus,
            affinity: options.cpu_affinity,
            shards,
            streams: options.stream_placement,
            zerocopy: options.zerocopy,
        })
    }

    /// What the layout does that was likely not meant.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.affinity == CpuAffinity::Pin
            && self.shards > self.cpus.len()
            && !self.cpus.is_empty()
        {
            warnings.push(format!(
                "runtime: {} shards pinned to {} CPUs: some CPUs run several shards; `cpu_affinity: none` lets the system spread them",
                self.shards,
                self.cpus.len()
            ));
        }
        warnings
    }

    /// The CPU shard `index` is pinned to, if it is.
    fn cpu(&self, index: usize) -> Option<usize> {
        match self.affinity {
            CpuAffinity::Pin if !self.cpus.is_empty() => Some(self.cpus[index % self.cpus.len()]),
            _ => None,
        }
    }

    fn apply(&self, index: usize, thread: Option<i32>) -> io::Result<()> {
        match self.cpu(index) {
            Some(cpu) => ours_net_sys::set_thread_affinity(thread, &[cpu]),
            None if self.cpus.is_empty() => Ok(()),
            None => ours_net_sys::set_thread_affinity(thread, &self.cpus),
        }
    }
}

fn list(cpus: &[usize]) -> String {
    cpus.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub struct Shard {
    pub info: ShardInfo,
    handle: Handle,
    /// The kernel's id of the shard's thread.
    thread_id: i32,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Shard {
    /// Runs `f` with this shard's runtime as the current one: sockets made there register with
    /// its reactor and tasks spawned there run on it.
    pub fn enter<T>(&self, f: impl FnOnce() -> T) -> T {
        let _guard = self.handle.enter();
        f()
    }

    /// Where an inbound takes the addresses over itself rather than receiving them.
    pub fn owned(&self) -> ShardInfo {
        self.info.owned()
    }

    /// Where an inbound receives the sockets of this shard from the one it replaces.
    pub fn handed(&self) -> ShardInfo {
        self.info.handed()
    }
}

pub struct Runtime {
    shards: Vec<Shard>,
    handover: Arc<Handover>,
    balancer: Arc<Balancer>,
    layout: Arc<Mutex<Layout>>,
    monitor: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
}

/// Sets how far zerocopy goes from the next send on.
fn set_zerocopy(zerocopy: Zerocopy) {
    use ours_net_sys::zerocopy::{Extent, set_extent};
    set_extent(match zerocopy {
        Zerocopy::Off => Extent::Off,
        Zerocopy::Basic => Extent::Basic,
        Zerocopy::All => Extent::All,
    });
}

impl Runtime {
    /// A shard on each of `cpus`, or a single unpinned one when the list is empty.
    pub fn new(cpus: &[usize]) -> io::Result<Self> {
        Runtime::start(&Layout::pinned(cpus))
    }

    pub fn start(layout: &Layout) -> io::Result<Self> {
        let count = layout.shards.max(1);
        let balancer = Balancer::new(count);
        balancer.set_spread(layout.streams == StreamPlacement::Spread);
        set_zerocopy(layout.zerocopy);
        let mut runtime = Runtime {
            shards: Vec::with_capacity(count),
            handover: Handover::new(count),
            balancer: Arc::clone(&balancer),
            layout: Arc::new(Mutex::new(layout.clone())),
            monitor: None,
        };
        for index in 0..count {
            let cpu = layout.cpu(index);
            let info = ShardInfo {
                index,
                count,
                cpu,
                owned: true,
            };
            let (handle_sender, handle_receiver) = mpsc::channel();
            let (stop, stopped) = oneshot::channel::<()>();
            let (layout, balancer) = (layout.clone(), Arc::clone(&balancer));
            let thread = std::thread::Builder::new()
                .name(format!("shard-{index}"))
                .spawn(move || {
                    if let Err(error) = layout.apply(index, None) {
                        warn!("shard {index}: CPU affinity: {error}");
                    }
                    let built = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    let shard_runtime = match built {
                        Ok(shard_runtime) => shard_runtime,
                        Err(error) => return drop(handle_sender.send(Err(error))),
                    };
                    let handed = balancer.enter(index);
                    shard_runtime.spawn(trim_caches());
                    let _ = handle_sender.send(Ok((
                        shard_runtime.handle().clone(),
                        ours_net_sys::current_thread_id(),
                    )));
                    shard_runtime.block_on(async {
                        tokio::select! {
                            _ = stopped => {}
                            () = handed => {}
                        }
                    });
                })?;
            let (handle, thread_id) = handle_receiver
                .recv()
                .map_err(|_| io::Error::other("shard thread exited"))??;
            runtime.shards.push(Shard {
                info,
                handle,
                thread_id,
                stop: Some(stop),
                thread: Some(thread),
            });
        }
        if count > 1 {
            let threads: Vec<i32> = runtime.shards.iter().map(|shard| shard.thread_id).collect();
            let (stop, stopped) = mpsc::channel();
            let (layout, balancer) = (Arc::clone(&runtime.layout), Arc::clone(&balancer));
            let thread = std::thread::Builder::new()
                .name("shard-load".to_string())
                // jemalloc sets up the thread's cache on its first allocation, deeper than 64 KiB
                // in a debug build; the pages are only touched as the stack grows.
                .stack_size(256 * 1024)
                .spawn(move || monitor(&balancer, &layout, &threads, &stopped))?;
            runtime.monitor = Some((stop, thread));
        }
        Ok(runtime)
    }

    pub fn shards(&self) -> &[Shard] {
        &self.shards
    }

    pub fn handover(&self) -> &Arc<Handover> {
        &self.handover
    }

    pub fn balancer(&self) -> &Arc<Balancer> {
        &self.balancer
    }

    pub fn layout(&self) -> Layout {
        self.layout
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Moves the running shards onto the CPUs of `layout`. Their number is fixed at start: a
    /// different one is reported, to take effect after a restart.
    pub fn apply(&self, layout: &Layout) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut current = self
            .layout
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if layout.shards != current.shards {
            warnings.push(format!(
                "runtime.shards: {} running, {} configured: restart to change it",
                current.shards, layout.shards
            ));
        }
        self.balancer
            .set_spread(layout.streams == StreamPlacement::Spread);
        set_zerocopy(layout.zerocopy);
        let moved = Layout {
            shards: current.shards,
            ..layout.clone()
        };
        if moved == *current {
            return warnings;
        }
        for shard in &self.shards {
            if let Err(error) = moved.apply(shard.info.index, Some(shard.thread_id)) {
                warnings.push(format!("shard {}: CPU affinity: {error}", shard.info.index));
            }
        }
        warnings.extend(moved.warnings());
        *current = moved;
        warnings
    }
}

impl Drop for Runtime {
    /// Stops every shard; tasks still running on one are dropped with its runtime.
    fn drop(&mut self) {
        if let Some((stop, thread)) = self.monitor.take() {
            drop(stop);
            let _ = thread.join();
        }
        for shard in &mut self.shards {
            if let Some(stop) = shard.stop.take() {
                let _ = stop.send(());
            }
        }
        for shard in &mut self.shards {
            if let Some(thread) = shard.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

/// Samples the CPU load of the shards every [`TICK`] until `stopped` disconnects: pinned, the busy
/// share of each one's CPU from `/proc/stat`, which also counts the interrupts and other
/// processes there; unpinned, the CPU time of the shard's thread.
/// Trims the shard's buffer caches.
async fn trim_caches() {
    let mut tick = tokio::time::interval(TRIM);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        ours_bufpool::trim_thread();
    }
}

fn monitor(
    balancer: &Balancer,
    layout: &Mutex<Layout>,
    threads: &[i32],
    stopped: &mpsc::Receiver<()>,
) {
    let mut cores = CoreTimes::open();
    let mut previous_threads: Vec<Option<Duration>> = vec![None; threads.len()];
    let mut averages = vec![0u32; threads.len()];
    let mut last = Instant::now();
    let mut ticks = 0u32;
    while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(TICK) {
        let now = Instant::now();
        let elapsed = now - last;
        last = now;
        let layout = layout
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let pinned = layout.affinity == CpuAffinity::Pin && !layout.cpus.is_empty();
        if pinned && let Some(cores) = &mut cores {
            cores.sample();
        }
        for (index, &thread) in threads.iter().enumerate() {
            let used = ours_net_sys::thread_cpu_time(thread).ok();
            let since = previous_threads[index].replace(used.unwrap_or_default());
            let busy = match (pinned, layout.cpu(index), &cores) {
                (true, Some(cpu), Some(cores)) => cores.busy(cpu),
                _ => match (used, since) {
                    (Some(used), Some(since)) if !elapsed.is_zero() => Some(
                        (used.saturating_sub(since).as_secs_f64() / elapsed.as_secs_f64()
                            * f64::from(CPU_FULL)) as u32,
                    ),
                    _ => None,
                },
            };
            if let Some(busy) = busy {
                balancer.set_sample(index, busy);
                let average = &mut averages[index];
                *average = (*average * (SMOOTHING - 1) + busy.min(CPU_FULL)) / SMOOTHING;
                balancer.set_cpu(index, *average);
            }
        }
        ticks += 1;
        if ticks.is_multiple_of(TICKS_PER_EPOCH) {
            balancer.advance();
        }
    }
}

/// The time each CPU spent busy and in all, from `/proc/stat`, between the last two samples.
struct CoreTimes {
    file: File,
    text: Vec<u8>,
    /// By CPU: busy and total ticks at the last sample, and their growth since the one before.
    cores: Vec<[u64; 4]>,
}

impl CoreTimes {
    fn open() -> Option<CoreTimes> {
        let file = File::open("/proc/stat").ok()?;
        let mut times = CoreTimes {
            file,
            text: vec![0; 4096],
            cores: Vec::new(),
        };
        times.sample();
        Some(times)
    }

    fn sample(&mut self) {
        let mut length = 0;
        loop {
            match self.file.read_at(&mut self.text[length..], length as u64) {
                Ok(0) => break,
                Ok(read) => {
                    length += read;
                    if length == self.text.len() {
                        self.text.resize(length * 2, 0);
                    }
                }
                Err(_) => return,
            }
        }
        let text = String::from_utf8_lossy(&self.text[..length]);
        for (cpu, busy, total) in text.lines().filter_map(parse_cpu_line) {
            if self.cores.len() <= cpu {
                self.cores.resize(cpu + 1, [0; 4]);
            }
            let core = &mut self.cores[cpu];
            *core = [
                busy,
                total,
                busy.saturating_sub(core[0]),
                total.saturating_sub(core[1]),
            ];
        }
    }

    /// The busy share of `cpu` between the last two samples, in thousandths.
    fn busy(&self, cpu: usize) -> Option<u32> {
        let [_, _, busy, total] = *self.cores.get(cpu)?;
        (total > 0).then(|| (busy * u64::from(CPU_FULL) / total) as u32)
    }
}

/// A `cpuN` line of `/proc/stat`: the CPU, its busy ticks (user, nice, system, irq, softirq,
/// steal) and all its ticks.
fn parse_cpu_line(line: &str) -> Option<(usize, u64, u64)> {
    let rest = line
        .strip_prefix("cpu")
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))?;
    let mut fields = rest.split_ascii_whitespace();
    let cpu = fields.next()?.parse().ok()?;
    let ticks: Vec<u64> = fields
        .take(8)
        .map(|field| field.parse().unwrap_or(0))
        .collect();
    let tick = |index: usize| ticks.get(index).copied().unwrap_or(0);
    let busy = tick(0) + tick(1) + tick(2) + tick(5) + tick(6) + tick(7);
    let total = busy + tick(3) + tick(4);
    Some((cpu, busy, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_ticks_of_a_cpu() {
        assert_eq!(
            parse_cpu_line("cpu  10 0 5 100 0 0 0 0 0 0"),
            None,
            "the sum of all CPUs is not one"
        );
        assert_eq!(
            parse_cpu_line("cpu3 10 1 5 100 4 2 3 1 0 0"),
            Some((3, 22, 126))
        );
        assert_eq!(parse_cpu_line("intr 1 2 3"), None);
    }

    #[test]
    fn layout_takes_listed_cpus_only_from_the_mask() {
        let allowed = [0, 1, 2, 3];
        let auto = Layout::of(&RuntimeOptions::default(), &allowed, usize::MAX).unwrap();
        assert_eq!(
            auto,
            Layout {
                cpus: vec![0, 1, 2, 3],
                affinity: CpuAffinity::None,
                shards: 4,
                streams: StreamPlacement::Spread,
                zerocopy: Zerocopy::Basic,
            }
        );
        let listed = RuntimeOptions {
            cpus: Cpus::List(vec![2, 3]),
            ..Default::default()
        };
        assert_eq!(Layout::of(&listed, &allowed, usize::MAX).unwrap().shards, 2);
        assert_eq!(Layout::of(&listed, &allowed, 1).unwrap().shards, 1);
        let quota = Layout::of(&RuntimeOptions::default(), &allowed, 2).unwrap();
        assert_eq!((quota.cpus.as_slice(), quota.shards), (&[0, 1, 2, 3][..], 2));
        let outside = RuntimeOptions {
            cpus: Cpus::List(vec![1, 7]),
            ..Default::default()
        };
        let error = Layout::of(&outside, &allowed, usize::MAX).unwrap_err();
        assert!(error.contains("CPU 7"), "{error}");
        let more = RuntimeOptions {
            cpus: Cpus::List(vec![1]),
            cpu_affinity: CpuAffinity::Pin,
            shards: 3,
            ..Default::default()
        };
        let more = Layout::of(&more, &allowed, 1).unwrap();
        assert_eq!(
            (more.cpu(0), more.cpu(1), more.cpu(2)),
            (Some(1), Some(1), Some(1))
        );
        assert_eq!(more.warnings().len(), 1);
        let free = Layout {
            affinity: CpuAffinity::None,
            ..more
        };
        assert_eq!(free.cpu(0), None);
        assert!(free.warnings().is_empty());
    }

    #[test]
    fn the_quic_window_budget_is_zero_for_the_default() {
        let decode = |text: &str| {
            let options: RuntimeOptions = ours_codec::decode_new(
                &ours_json::parse(text.as_bytes()).unwrap(),
                &mut ours_codec::Cx::new(),
            )
            .unwrap();
            options.quic_window_budget()
        };
        assert_eq!(decode(r#"{"quic_window_budget": "8 MB"}"#), Some(8 << 20));
        assert_eq!(decode(r#"{"quic_window_budget": 0}"#), None);
        assert_eq!(decode("{}"), None);
        assert_eq!(decode(r#"{"quic_window_budget": -1}"#), Some(u64::MAX));
    }

    #[test]
    fn layout_takes_zerocopy_with_basic_for_the_default() {
        let decode = |text: &str| {
            let options: RuntimeOptions = ours_codec::decode_new(
                &ours_json::parse(text.as_bytes()).unwrap(),
                &mut ours_codec::Cx::new(),
            )
            .map_err(|error| error.to_string())?;
            Ok::<_, String>(Layout::of(&options, &[0], 1).unwrap().zerocopy)
        };
        assert_eq!(decode("{}"), Ok(Zerocopy::Basic));
        assert_eq!(decode(r#"{"zerocopy": "off"}"#), Ok(Zerocopy::Off));
        assert_eq!(decode(r#"{"zerocopy": "all"}"#), Ok(Zerocopy::All));
        let error = decode(r#"{"zerocopy": "yes"}"#).unwrap_err();
        assert!(error.contains("unknown zerocopy: yes"), "{error}");
    }
}
