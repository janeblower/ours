//! Remote addresses resolved through the instance's DNS, never the host resolver.
use crate::dialer::{Dialer, PacketSocket};
use ours_api::{Destination, DnsContext, Lookup, Resolver, Stream};
use ours_dns_types::options::RemoteDNSServerOptions;
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};

/// How long an attempt to reach a server gets before another starts beside it (the connection
/// attempt delay of RFC 8305, section 5). A path may drop every SYN of one connection while a
/// new one goes through at once; waiting it out would spend the whole query deadline on it.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
/// Attempts at most: each address once, and a second round while that stays within this.
const MAX_ATTEMPTS: usize = 4;
#[derive(Clone)]
pub(crate) enum Address {
    Socket(SocketAddr),
    Domain {
        host: Arc<str>,
        port: u16,
        resolver: Option<Resolver>,
        context: DnsContext,
    },
}
impl From<SocketAddr> for Address {
    fn from(v: SocketAddr) -> Self {
        Self::Socket(v)
    }
}
impl Address {
    pub fn new(
        options: &RemoteDNSServerOptions,
        default_port: u16,
        context: &DnsContext,
    ) -> Result<Self, String> {
        let host = options
            .address
            .server
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = if options.address.server_port == 0 {
            default_port
        } else {
            options.address.server_port
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Socket(SocketAddr::new(ip, port)));
        }
        if host.is_empty() || host.contains([':', '/', '\0', ' ', '\r', '\n']) {
            return Err(format!("invalid server address: {host}:{port}"));
        }
        crate::Name::parse(host).map_err(|e| e.to_string())?;
        let dialer = &options.local.dialer;
        let mut resolver = dialer
            .dialer
            .domain_resolver
            .as_ref()
            .map(ours_config::options::resolver);
        if let Some(resolver) = &mut resolver
            && dialer.dialer.domain_strategy != Default::default()
        {
            resolver.strategy = dialer.dialer.domain_strategy;
        }
        if resolver.as_ref().is_none_or(|r| r.server.is_empty()) && dialer.detour.is_empty() {
            return Err("missing domain resolver for domain server address".into());
        }
        Ok(Self::Domain {
            host: Arc::from(host),
            port,
            resolver,
            context: context.clone(),
        })
    }
    pub(crate) async fn destinations(&self) -> io::Result<Vec<Destination>> {
        match self {
            Self::Socket(a) => Ok(vec![Destination::Socket(*a)]),
            Self::Domain {
                host,
                port,
                resolver: None,
                ..
            } => Ok(vec![Destination::Domain(Arc::clone(host), *port)]),
            Self::Domain {
                host,
                port,
                resolver,
                context,
            } => {
                let dns = context
                    .dns
                    .upgrade()
                    .ok_or_else(|| io::Error::other("DNS is not ready for server bootstrap"))?;
                let ips = dns
                    .lookup(
                        host,
                        Lookup {
                            resolver: resolver.as_ref(),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(io::Error::other)?;
                if ips.is_empty() {
                    return Err(io::Error::other("DNS server address has no IP addresses"));
                }
                Ok(ips
                    .into_iter()
                    .map(|ip| Destination::Socket(SocketAddr::new(ip, *port)))
                    .collect())
            }
        }
    }
    pub async fn stream(&self, dialer: &Dialer) -> io::Result<Stream> {
        let destinations = self.destinations().await?;
        let attempts = (destinations.len() * 2)
            .clamp(destinations.len(), MAX_ATTEMPTS.max(destinations.len()));
        race(attempts, ATTEMPT_DELAY, |n| {
            dialer.stream_to(destinations[n % destinations.len()].clone())
        })
        .await
    }
    pub async fn packet(&self, dialer: &Dialer) -> io::Result<PacketSocket> {
        let mut last = io::Error::other("no DNS server addresses");
        for destination in self.destinations().await? {
            match dialer.packet_to(destination).await {
                Ok(socket) => return Ok(socket),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// Runs `start(0)`, then the next attempt once the last has had `delay` or every running one
/// failed, until one succeeds; the error of the last to fail otherwise.
async fn race<T, F: Future<Output = io::Result<T>>>(
    attempts: usize,
    delay: Duration,
    mut start: impl FnMut(usize) -> F,
) -> io::Result<T> {
    let mut running: Vec<Pin<Box<F>>> = Vec::new();
    let mut started = 0;
    let mut last = io::Error::other("no DNS server addresses");
    let mut timer = Box::pin(tokio::time::sleep(delay));
    std::future::poll_fn(|cx| {
        loop {
            if started < attempts && (running.is_empty() || timer.as_mut().poll(cx).is_ready()) {
                running.push(Box::pin(start(started)));
                started += 1;
                timer.as_mut().reset(tokio::time::Instant::now() + delay);
            }
            let mut at = 0;
            while at < running.len() {
                match running[at].as_mut().poll(cx) {
                    Poll::Ready(Ok(value)) => return Poll::Ready(Ok(value)),
                    Poll::Ready(Err(error)) => {
                        last = error;
                        drop(running.swap_remove(at));
                    }
                    Poll::Pending => at += 1,
                }
            }
            if started == attempts {
                if running.is_empty() {
                    return Poll::Ready(Err(std::mem::replace(
                        &mut last,
                        io::Error::other("no DNS server addresses"),
                    )));
                }
                return Poll::Pending;
            }
            if !running.is_empty() && timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use ours_api::lock;
    use std::sync::Mutex;
    use tokio::time::Instant;

    const DELAY: Duration = Duration::from_millis(50);

    /// Attempt `n` waits `plan[n].0` and then succeeds or fails; `None` never ends.
    async fn run(plan: &[Option<(u64, bool)>]) -> (io::Result<usize>, Vec<usize>, Duration) {
        let started = Mutex::new(Vec::new());
        let begin = Instant::now();
        let result = race(plan.len(), DELAY, |n| {
            lock(&started).push(n);
            let step = plan[n];
            async move {
                let Some((millis, ok)) = step else {
                    return std::future::pending().await;
                };
                tokio::time::sleep(Duration::from_millis(millis)).await;
                if ok {
                    Ok(n)
                } else {
                    Err(io::Error::other(format!("attempt {n}")))
                }
            }
        })
        .await;
        (result, started.into_inner().unwrap(), begin.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_attempt_is_overtaken_by_the_next() {
        let (result, started, took) = run(&[None, Some((10, true))]).await;
        assert_eq!(result.unwrap(), 1);
        assert_eq!(started, [0, 1]);
        assert_eq!(took, DELAY + Duration::from_millis(10));
    }

    #[tokio::test(start_paused = true)]
    async fn a_quick_success_starts_no_other_attempt() {
        let (result, started, _) = run(&[Some((5, true)), Some((0, true))]).await;
        assert_eq!(result.unwrap(), 0);
        assert_eq!(started, [0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_moves_on_without_waiting_for_the_delay() {
        let (result, started, took) =
            run(&[Some((0, false)), Some((0, false)), Some((0, true))]).await;
        assert_eq!(result.unwrap(), 2);
        assert_eq!(started, [0, 1, 2]);
        assert_eq!(took, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn every_attempt_failing_gives_the_last_error() {
        let (result, started, _) =
            run(&[Some((0, false)), Some((80, false)), Some((0, false))]).await;
        assert_eq!(result.unwrap_err().to_string(), "attempt 1");
        assert_eq!(started, [0, 1, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_attempt_still_wins_when_the_others_fail() {
        let (result, started, _) =
            run(&[Some((120, true)), Some((0, false)), Some((0, false))]).await;
        assert_eq!(result.unwrap(), 0);
        assert_eq!(started, [0, 1, 2]);
    }
}
