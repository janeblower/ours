//! What a panic ends: in a connection's task only that connection, anywhere else the process.
//!
//! A connection's task runs [`isolate`]d: a panic in it is caught there and the connection is
//! dropped. The binary's panic hook asks [`isolated`] which it was; any other panic calls
//! [`stop`], and the binary leaves through [`stopped`] the way it does on SIGTERM, undoing what
//! it set up in the kernel, rather than going on with a task of its core gone.

use std::cell::Cell;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use tokio::sync::Notify;

thread_local! {
    static ISOLATED: Cell<bool> = const { Cell::new(false) };
}

static STOPPING: AtomicBool = AtomicBool::new(false);
static STOP: Notify = Notify::const_new();

/// Whether the code running on this thread is a connection's, which a panic only closes.
pub fn isolated() -> bool {
    ISOLATED.with(Cell::get)
}

/// Runs a connection's `task`; a panic in it ends the task, not the process.
pub async fn isolate<T: Future<Output = ()>>(task: T) {
    guarded(task, true).await;
}

/// Runs `task`, `None` if it panicked. Unlike [`isolate`] the panic is still the process's:
/// the hook has asked it to [`stop`].
pub async fn caught<T: Future>(task: T) -> Option<T::Output> {
    guarded(task, false).await
}

async fn guarded<T: Future>(task: T, isolated: bool) -> Option<T::Output> {
    let mut task = std::pin::pin!(task);
    std::future::poll_fn(|cx| {
        let outer = ISOLATED.replace(isolated);
        let polled = catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx)));
        ISOLATED.set(outer);
        match polled {
            Ok(Poll::Ready(output)) => Poll::Ready(Some(output)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_) => Poll::Ready(None),
        }
    })
    .await
}

/// Asks the process to stop: a panic outside a connection left it without part of itself.
pub fn stop() {
    STOPPING.store(true, Ordering::Relaxed);
    STOP.notify_one();
}

/// Whether [`stop`] was called.
pub fn stopping() -> bool {
    STOPPING.load(Ordering::Relaxed)
}

/// Resolves once [`stop`] was called.
pub async fn stopped() {
    while !stopping() {
        STOP.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_in_an_isolated_task_ends_only_it() {
        let seen = std::sync::Arc::new(AtomicBool::new(false));
        let hook = std::panic::take_hook();
        let inside = std::sync::Arc::clone(&seen);
        std::panic::set_hook(Box::new(move |_| {
            inside.fetch_or(isolated(), Ordering::Relaxed);
        }));
        let task = crate::task::spawn(isolate(async { panic!("in a connection") }));
        let joined = task.await;
        std::panic::set_hook(hook);
        assert!(
            joined.is_ok(),
            "the task's panic was not caught: {joined:?}"
        );
        assert!(
            seen.load(Ordering::Relaxed),
            "the hook did not see the panic as a connection's"
        );
        assert!(!isolated(), "the flag outlived the task");
        assert_eq!(caught(async { 7 }).await, Some(7));
    }
}
