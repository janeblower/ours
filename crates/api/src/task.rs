//! Spawning behind one future type: tokio compiles its task machinery once per type spawned,
//! hundreds of kilobytes across every protocol. The price is an allocation per task.

use std::future::Future;
use std::pin::Pin;

use tokio::task::JoinHandle;

pub type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// `tokio::spawn` through one instance of tokio's task code per output type. The rest of ours
/// spawns through here: a task that serves a connection through [`spawn_isolated`].
#[expect(clippy::disallowed_methods, reason = "the one way to tokio::spawn")]
pub fn spawn<T: Send + 'static>(task: impl Future<Output = T> + Send + 'static) -> JoinHandle<T> {
    tokio::spawn(boxed(task))
}

/// `task` as the one future type that [`spawn`] and the `JoinSet`s of ours run.
pub fn boxed<T>(task: impl Future<Output = T> + Send + 'static) -> Task<T> {
    Box::pin(task)
}

/// [`spawn`] into `set`. A task that serves a connection goes in through [`isolate`], so its panic
/// ends only it.
///
/// [`isolate`]: crate::panic::isolate
#[expect(clippy::disallowed_methods, reason = "the one way to JoinSet::spawn")]
pub fn spawn_in<T: Send + 'static>(
    set: &mut tokio::task::JoinSet<T>,
    task: impl Future<Output = T> + Send + 'static,
) -> tokio::task::AbortHandle {
    set.spawn(boxed(task))
}

/// [`spawn`] for a task of a connection: a panic in it ends the task, not the process.
pub fn spawn_isolated(task: impl Future<Output = ()> + Send + 'static) -> JoinHandle<()> {
    spawn(crate::panic::isolate(task))
}

/// [`spawn_isolated`] for a task others rely on, such as one that reads a session's frames:
/// `panicked` runs when a panic ended it, to close what it served.
pub fn spawn_isolated_or(
    task: impl Future<Output = ()> + Send + 'static,
    panicked: impl FnOnce() + Send + 'static,
) -> JoinHandle<()> {
    spawn(async move {
        let mut ended = false;
        crate::panic::isolate(async {
            task.await;
            ended = true;
        })
        .await;
        if !ended {
            panicked();
        }
    })
}
