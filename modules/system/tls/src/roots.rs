//! The certificate store (`certificate` in the configuration; `common/certificate` in sing-box
//! 1.14.4): the roots TLS clients verify servers against, unless their own options give others.
//! Files and directories it names are read again when they change.

use std::fmt;
use std::sync::{Arc, Mutex, Weak};

use crate::CertificateOptions;
use arc_swap::ArcSwap;
use ours_net_sys::watch::Watcher;
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::CertificateDer;
use tokio::task::AbortHandle;
use tracing::{error, info, warn};

const BUNDLED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/roots.der"));
/// The offset and length of each root in [`BUNDLED`], and a bit per store that holds it, in the
/// order `build.rs` lists the stores.
const ENTRIES: &[(usize, usize, u8)] = include!(concat!(env!("OUT_DIR"), "/roots.rs"));
const MOZILLA: u8 = 1;
const CHROME: u8 = 2;

/// The store of whichever configuration runs; outbounds keep the same one across reloads.
pub struct Certificates {
    current: ArcSwap<Loaded>,
    watching: Mutex<Vec<AbortHandle>>,
    /// The instance's time, which certificates are checked at.
    clock: ours_ntp_wire::clock::Clock,
}

/// A store read from its options.
pub struct Loaded {
    options: CertificateOptions,
    /// Read once per store, as sing-box does, and kept when its files change.
    system: std::sync::OnceLock<Arc<Vec<CertificateDer<'static>>>>,
    verifier: std::sync::OnceLock<Option<Arc<WebPkiServerVerifier>>>,
}

impl fmt::Debug for Certificates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificates")
            .field("store", &self.current.load().options.store)
            .finish()
    }
}

impl Certificates {
    pub fn new(options: Option<&CertificateOptions>) -> Result<Arc<Certificates>, String> {
        Certificates::with_clock(options, ours_ntp_wire::clock::Clock::default())
    }

    /// A store whose clients and servers read the time from `clock`.
    pub fn with_clock(
        options: Option<&CertificateOptions>,
        clock: ours_ntp_wire::clock::Clock,
    ) -> Result<Arc<Certificates>, String> {
        let loaded = Loaded::read(normalized(options), None)?;
        Ok(Arc::new(Certificates {
            current: ArcSwap::from_pointee(loaded),
            watching: Mutex::new(Vec::new()),
            clock,
        }))
    }

    pub fn clock(&self) -> &ours_ntp_wire::clock::Clock {
        &self.clock
    }

    /// Reads the store `options` describe for a reload, or none if it is the one running.
    pub fn prepare(&self, options: Option<&CertificateOptions>) -> Result<Option<Loaded>, String> {
        let options = normalized(options);
        let current = self.current.load();
        if current.options == options {
            return Ok(None);
        }
        let system = (current.options.store == "system")
            .then(|| current.system.get().cloned())
            .flatten();
        Loaded::read(options, system).map(Some)
    }

    /// Moves to a prepared store; its files are watched once [`Certificates::watch`] is called.
    pub fn set(&self, loaded: Loaded) {
        self.stop();
        self.current.store(Arc::new(loaded));
    }

    /// Reads the store again whenever one of its files changes; called inside a runtime.
    pub fn watch(self: &Arc<Self>) {
        self.stop();
        let options = self.current.load().options.clone();
        let mut handles = Vec::new();
        let files = options.certificate_path.iter().map(|path| (path, false));
        let directories = options
            .certificate_directory_path
            .iter()
            .map(|path| (path, true));
        for (path, directory) in files.chain(directories) {
            let watcher = crate::absolute(path).and_then(|path| {
                if directory {
                    Watcher::directory(&path)
                } else {
                    Watcher::new(&path)
                }
            });
            match watcher {
                Ok(watcher) => handles.push(
                    ours_api::task::spawn(reload(Arc::downgrade(self), watcher)).abort_handle(),
                ),
                Err(error) => warn!("watch certificate {path}: {error}"),
            }
        }
        *self
            .watching
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = handles;
    }

    pub fn stop(&self) {
        for handle in self
            .watching
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain(..)
        {
            handle.abort();
        }
    }

    pub(crate) fn verifier(&self) -> Option<Arc<WebPkiServerVerifier>> {
        let current = self.current.load();
        current
            .verifier
            .get_or_init(|| {
                current.load_verifier().unwrap_or_else(|error| {
                    // Default system loading has no configuration to validate here. A
                    // load failure must still fail certificate verification closed.
                    warn!("{error}");
                    None
                })
            })
            .clone()
    }
}

impl ours_tls13::verify::RootStore for Certificates {
    fn verifier(&self) -> Option<Arc<WebPkiServerVerifier>> {
        Certificates::verifier(self)
    }
}

impl Drop for Certificates {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn reload(certificates: Weak<Certificates>, mut watcher: Watcher) {
    loop {
        if let Err(error) = watcher.changed().await {
            error!("watch certificates: {error}");
            return;
        }
        let Some(certificates) = certificates.upgrade() else {
            return;
        };
        let current = certificates.current.load_full();
        match Loaded::read(current.options.clone(), current.system.get().cloned()) {
            Ok(loaded) => {
                certificates.current.store(Arc::new(loaded));
                info!("reloaded certificates");
            }
            Err(error) => error!("reload certificates: {error}"),
        }
    }
}

/// No `certificate` section is the system store, as is an empty `store`.
fn normalized(options: Option<&CertificateOptions>) -> CertificateOptions {
    let mut options = options.cloned().unwrap_or_default();
    if options.store.is_empty() {
        options.store = "system".to_string();
    }
    options
}

impl Loaded {
    fn read(
        options: CertificateOptions,
        system: Option<Arc<Vec<CertificateDer<'static>>>>,
    ) -> Result<Loaded, String> {
        // Most instances never verify against the system store: direct/SS, TLS
        // servers, and clients with explicit CAs need none of it. User supplied
        // PEM/files/directories remain eagerly validated for check and reload.
        let lazy = options.store == "system"
            && options.certificate.is_empty()
            && options.certificate_path.is_empty()
            && options.certificate_directory_path.is_empty();
        let loaded = Loaded {
            options,
            system: std::sync::OnceLock::new(),
            verifier: std::sync::OnceLock::new(),
        };
        if let Some(system) = system.filter(|_| loaded.options.store == "system") {
            let _ = loaded.system.set(system);
        }
        if !lazy {
            let verifier = loaded.load_verifier()?;
            let _ = loaded.verifier.set(verifier);
        }
        Ok(loaded)
    }

    fn load_verifier(&self) -> Result<Option<Arc<WebPkiServerVerifier>>, String> {
        let (system, roots) = roots(&self.options, self.system.get().cloned())
            .map_err(|error| format!("initializing certificate store: {error}"))?;
        let _ = self.system.set(system);
        let verifier = if roots.is_empty() {
            None
        } else {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|error| format!("initializing certificate store: {error}"))?;
            Some(verifier)
        };
        Ok(verifier)
    }
}

/// Go's `Store.load`: the base store, then the certificates written in place, the files, and
/// whatever the directories hold.
fn roots(
    options: &CertificateOptions,
    system: Option<Arc<Vec<CertificateDer<'static>>>>,
) -> Result<(Arc<Vec<CertificateDer<'static>>>, RootCertStore), String> {
    let system = match options.store.as_str() {
        "system" => system.unwrap_or_else(|| Arc::new(load_system())),
        "mozilla" | "chrome" | "none" => Arc::new(Vec::new()),
        store => return Err(format!("unknown certificate store: {store}")),
    };
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(system.iter().cloned());
    let bundled = match options.store.as_str() {
        "mozilla" => Some((MOZILLA, "Mozilla")),
        "chrome" => Some((CHROME, "Chrome")),
        _ => None,
    };
    if let Some((store, name)) = bundled {
        let certificates = ENTRIES
            .iter()
            .filter(|(_, _, stores)| stores & store != 0)
            .map(|&(offset, length, _)| CertificateDer::from(&BUNDLED[offset..offset + length]));
        let (added, _) = roots.add_parsable_certificates(certificates);
        if added == 0 {
            return Err(format!("invalid {name} included certificates"));
        }
    }
    if !options.certificate.is_empty() {
        add(&mut roots, options.certificate.join("\n").as_bytes())
            .ok_or("invalid certificate PEM strings")?;
    }
    for path in options.certificate_path.iter() {
        let pem = crate::read(path)?;
        add(&mut roots, &pem).ok_or_else(|| format!("invalid certificate PEM file: {path}"))?;
    }
    for directory in options.certificate_directory_path.iter() {
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "invalid certificate directory: {directory}: {error}"
                ));
            }
        };
        for entry in entries.flatten() {
            if same_directory_link(&entry) {
                continue;
            }
            if let Ok(pem) = std::fs::read(entry.path()) {
                add(&mut roots, &pem);
            }
        }
    }
    Ok((system, roots))
}

/// Go's `AppendCertsFromPEM`: whether any certificate was added.
fn add(roots: &mut RootCertStore, pem: &[u8]) -> Option<()> {
    let (added, _) = roots.add_parsable_certificates(crate::certificates(pem));
    (added > 0).then_some(())
}

/// A link to a file in the same directory, as `/etc/ssl/certs` has for each hash: its target is
/// read anyway.
fn same_directory_link(entry: &std::fs::DirEntry) -> bool {
    entry.file_type().is_ok_and(|kind| kind.is_symlink())
        && std::fs::read_link(entry.path())
            .is_ok_and(|target| !target.as_os_str().as_encoded_bytes().contains(&b'/'))
}

fn load_system() -> Vec<CertificateDer<'static>> {
    let found = rustls_native_certs::load_native_certs();
    for error in &found.errors {
        warn!("load system certificates: {error}");
    }
    found.certs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_system_roots_load_only_when_verification_needs_them() {
        let certificates = Certificates::new(None).unwrap();
        let loaded = certificates.current.load_full();
        assert!(loaded.system.get().is_none());
        assert!(loaded.verifier.get().is_none());
        let first = certificates.verifier();
        assert!(loaded.system.get().is_some());
        assert!(loaded.verifier.get().is_some());
        let second = certificates.verifier();
        match (first, second) {
            (Some(first), Some(second)) => assert!(Arc::ptr_eq(&first, &second)),
            (None, None) => {}
            _ => panic!("the same store must reuse its verifier"),
        }
    }

    fn options(store: &str) -> CertificateOptions {
        CertificateOptions {
            store: store.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn bundled_stores_parse() {
        for store in ["mozilla", "chrome"] {
            let certificates = Certificates::new(Some(&options(store))).unwrap();
            assert!(certificates.verifier().is_some(), "{store}");
        }
        for (store, count) in [(MOZILLA, 173), (CHROME, 107)] {
            let held = ENTRIES.iter().filter(|entry| entry.2 & store != 0).count();
            assert_eq!(held, count, "store bit {store}");
        }
        let none = Certificates::new(Some(&options("none"))).unwrap();
        assert!(none.verifier().is_none());
        assert_eq!(
            Certificates::new(Some(&options("custom"))).unwrap_err(),
            "initializing certificate store: unknown certificate store: custom"
        );
    }

    #[test]
    fn prepare_keeps_the_running_store() {
        let certificates = Certificates::new(None).unwrap();
        assert!(
            certificates
                .prepare(Some(&options("system")))
                .unwrap()
                .is_none()
        );
        assert!(certificates.prepare(Some(&options(""))).unwrap().is_none());
        let changed = certificates
            .prepare(Some(&options("none")))
            .unwrap()
            .expect("another store");
        certificates.set(changed);
        assert!(certificates.verifier().is_none());
    }

    #[test]
    fn inline_certificates_must_parse() {
        let mut bad = options("none");
        bad.certificate.push("not a certificate".to_string());
        assert_eq!(
            Certificates::new(Some(&bad)).unwrap_err(),
            "initializing certificate store: invalid certificate PEM strings"
        );
    }
}
