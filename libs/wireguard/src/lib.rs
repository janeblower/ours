//! The WireGuard protocol without I/O: the handshake, sessions, cookies, timers and cryptokey
//! routing of the whitepaper, and the packet work a TUN device with offloads asks for. The
//! extensions of plain WireGuard plug in through [`ext`].

#![forbid(unsafe_code)]

pub mod allowed_ips;
#[cfg(feature = "awg")]
pub mod awg;
#[cfg(feature = "ciphers")]
pub mod ciphers;
pub mod cookie;
pub mod crypto;
pub mod device;
pub mod ext;
/// Locks `mutex`, taking the data of a holder that panicked: nothing here leaves it torn.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Read-locks `lock`, taking the data of a holder that panicked: nothing here leaves it torn.
fn read<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Write-locks `lock`, taking the data of a holder that panicked: nothing here leaves it torn.
fn write<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod hostile;
pub mod keys;
pub mod noise;
pub mod offload;
pub mod range;
pub mod replay;
pub mod session;
