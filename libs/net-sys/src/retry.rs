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
