//! A cancellation flag the outside world sets, turned into a future that
//! wakes everything waiting on it. The flag itself is an `AtomicBool` so
//! commands and tests can set it without knowing about the watcher.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use tokio::sync::watch;

/// Aborts the polling task when the scan or probe ends.
pub(super) struct Watcher {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Clone)]
pub(super) struct Token {
    receiver: watch::Receiver<bool>,
}

impl Token {
    pub(super) fn is_cancelled(&self) -> bool {
        *self.receiver.borrow()
    }

    pub(super) async fn cancelled(&mut self) {
        if self.is_cancelled() {
            return;
        }
        while self.receiver.changed().await.is_ok() {
            if self.is_cancelled() {
                return;
            }
        }
    }
}

/// Builds a token that becomes cancelled shortly after `flag` is set. The
/// watcher polls every 5 ms so a stop does not wait for a connect or banner
/// timeout; keep the returned `Watcher` alive while the token is used.
pub(super) fn watch(flag: Arc<AtomicBool>) -> (Token, Watcher) {
    let initial = flag.load(Ordering::Relaxed);
    let (sender, receiver) = watch::channel(initial);
    let handle = tokio::spawn(async move {
        loop {
            if flag.load(Ordering::Relaxed) {
                let _ = sender.send(true);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    (Token { receiver }, Watcher { handle })
}
