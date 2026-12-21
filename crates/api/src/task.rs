//! Spawning behind one future type: tokio compiles its task machinery once per type spawned,
//! hundreds of kilobytes across every protocol. The price is an allocation per task.

use std::future::Future;
use std::pin::Pin;

use tokio::task::JoinHandle;

pub type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// `tokio::spawn` through one instance of tokio's task code per output type.
pub fn spawn<T: Send + 'static>(task: impl Future<Output = T> + Send + 'static) -> JoinHandle<T> {
    tokio::spawn(boxed(task))
}

/// `task` as the one future type that [`spawn`] and the `JoinSet`s of ours run.
pub fn boxed<T>(task: impl Future<Output = T> + Send + 'static) -> Task<T> {
    Box::pin(task)
}

/// [`spawn`] for a task of a connection: a panic in it ends the task, not the process.
pub fn spawn_isolated(task: impl Future<Output = ()> + Send + 'static) -> JoinHandle<()> {
    spawn(crate::panic::isolate(task))
}
