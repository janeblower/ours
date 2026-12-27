use std::{
    io,
    time::{Duration, Instant},
};

/// Retry state shared by the TCP accept and UDP receive loops.
#[derive(Default)]
pub struct Retry {
    delay: Duration,
    logged: Option<Instant>,
}

impl Retry {
    pub async fn failed(&mut self, name: &str, operation: &str, error: io::Error) {
        const QUIET: Duration = Duration::from_secs(10);
        if self.logged.is_none_or(|at| at.elapsed() >= QUIET) {
            tracing::error!("{name}: {operation}: {error}");
            self.logged = Some(Instant::now());
        }
        self.delay = (self.delay * 2).clamp(Duration::from_millis(5), Duration::from_secs(1));
        tokio::time::sleep(self.delay).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket that fails for good, out of descriptors say, must not be retried in a busy loop.
    #[tokio::test(start_paused = true)]
    async fn repeated_failures_wait_longer_up_to_a_second() {
        let mut retry = Retry::default();
        let mut waited = Vec::new();
        for _ in 0..10 {
            let start = tokio::time::Instant::now();
            retry
                .failed("test", "accept", io::ErrorKind::Other.into())
                .await;
            waited.push(start.elapsed().as_millis());
        }
        assert_eq!(waited, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
    }
}
