//! Subscriptions in the binary: loading a configuration with what its subscriptions hold, and
//! `check --fetch`. The servers, their store and their downloads are the subscriptions' module's,
//! kept by the instance that runs.

#[cfg(feature = "subscriptions")]
use ours_api::lock;
use ours_mod_subscriptions::config::Subscription;

/// What the binary loads its configurations with: the subscriptions of the instance it runs,
/// and before there is one, what a first load read. The binary runs one instance.
#[cfg(feature = "subscriptions")]
static HELD: std::sync::Mutex<Option<std::sync::Arc<ours_mod_subscriptions::runtime::Manager>>> =
    std::sync::Mutex::new(None);

#[cfg(feature = "subscriptions")]
fn held() -> std::sync::Arc<ours_mod_subscriptions::runtime::Manager> {
    std::sync::Arc::clone(lock(&HELD).get_or_insert_default())
}

/// Has loads read what the subscriptions of `instance` hold, which takes over what was read
/// before it was built; before it starts, so its downloads begin from that.
pub fn attach(instance: &ours_kernel::Instance) {
    #[cfg(feature = "subscriptions")]
    if let Some(manager) = instance.service::<ours_mod_subscriptions::runtime::Manager>() {
        manager.adopt(&held());
        *lock(&HELD) = Some(manager);
    }
    #[cfg(not(feature = "subscriptions"))]
    let _ = instance;
}

/// A loaded configuration with its subscriptions.
pub struct Loaded {
    pub config: ours_api::config::Config,
    pub subscriptions: Vec<Subscription>,
    pub warnings: Vec<String>,
    /// Where each object was written.
    pub origins: Vec<ours_native_config::Origin>,
}

/// The subscriptions of a loaded configuration, as their module decoded the section.
pub fn of(config: &ours_api::config::Config) -> Vec<Subscription> {
    config
        .sections
        .get::<ours_mod_subscriptions::config::Subscriptions>("subscriptions")
        .map(|subscriptions| subscriptions.0.clone())
        .unwrap_or_default()
}

/// Loads a configuration with the servers its subscriptions hold, reading those not yet in the
/// store from their file or from the cache file; nothing goes to the network.
pub fn load(text: &str) -> Result<Loaded, ours_native_config::Error> {
    #[cfg(feature = "subscriptions")]
    return load_reading(text, held().reads());
    #[cfg(not(feature = "subscriptions"))]
    load_reading(text)
}

fn load_reading(
    text: &str,
    #[cfg(feature = "subscriptions")] reads: ours_mod_subscriptions::config::Reads,
) -> Result<Loaded, ours_native_config::Error> {
    let decoders = crate::modules::get().decoders();
    #[cfg(feature = "subscriptions")]
    let refusing = std::sync::Arc::new(Refusing {
        reads,
        refused: Default::default(),
    });
    #[cfg(feature = "subscriptions")]
    let decoders = decoders.with_held(
        "subscriptions",
        std::sync::Arc::new(ours_mod_subscriptions::config::Reads(
            std::sync::Arc::clone(&refusing) as _,
        )),
    );
    let mut loaded = ours_native_config::load_with(text, &decoders)?;
    // What was just read into the store is in the configuration only on a second pass.
    #[cfg(feature = "subscriptions")]
    if held().prime(&loaded.config.sections) {
        loaded = ours_native_config::load_with(text, &decoders)?;
    }
    // A server the configuration does not build with is left out, as one that does not decode
    // is: one bad server of a provider must not cost the others. Each pass leaves out the one
    // the build names, so a subscription's own servers bound the passes.
    #[cfg(feature = "subscriptions")]
    while !of(&loaded.config).is_empty()
        && let Err(error) = ours_kernel::Instance::check(&loaded.config, crate::modules::get())
        && let Some((server, reason)) = ours_kernel::failed_outbound(&error)
        && server.contains(ours_mod_subscriptions::config::SUBSCRIPTION_SEPARATOR)
        && refusing.refuse(server, reason)
    {
        loaded = ours_native_config::load_with(text, &decoders)?;
    }
    let subscriptions = of(&loaded.config);
    let mut warnings = warnings(&subscriptions);
    warnings.append(&mut loaded.warnings);
    Ok(Loaded {
        config: loaded.config,
        subscriptions,
        warnings,
        origins: loaded.origins,
    })
}

/// Loads `text` with the servers the subscriptions took in since the configuration that runs
/// was loaded, and `apply`s it; the servers before them stay in use unless that succeeds.
pub async fn reload<T>(
    text: &str,
    apply: impl AsyncFnOnce(&Loaded) -> Result<T, String>,
) -> Result<(T, Loaded), String> {
    #[cfg(feature = "subscriptions")]
    let trial = held().trial();
    let result = async {
        #[cfg(feature = "subscriptions")]
        let loaded = load_reading(text, trial.reads());
        #[cfg(not(feature = "subscriptions"))]
        let loaded = load_reading(text);
        let loaded = loaded.map_err(|error| error.located(text.as_bytes()))?;
        Ok((apply(&loaded).await?, loaded))
    }
    .await;
    #[cfg(feature = "subscriptions")]
    trial.settle(result.as_ref().map(drop).map_err(String::as_str));
    result
}

/// What the subscriptions hold, less the servers a build refused.
#[cfg(feature = "subscriptions")]
struct Refusing {
    reads: ours_mod_subscriptions::config::Reads,
    refused: std::sync::Mutex<std::collections::HashMap<String, String>>,
}

#[cfg(feature = "subscriptions")]
impl Refusing {
    /// Leaves `server` out from now on; false if it already was, which ends the passes.
    fn refuse(&self, server: &str, reason: &str) -> bool {
        lock(&self.refused)
            .insert(server.to_string(), reason.to_string())
            .is_none()
    }
}

#[cfg(feature = "subscriptions")]
impl ours_mod_subscriptions::config::Servers for Refusing {
    fn servers(
        &self,
        subscription: &Subscription,
    ) -> Option<Vec<ours_mod_subscriptions::config::Imported>> {
        self.reads.0.servers(subscription)
    }

    fn groups(&self, subscription: &Subscription) -> Vec<ours_mod_subscriptions::Group> {
        self.reads.0.groups(subscription)
    }

    fn report(&self, subscription: &Subscription, report: ours_mod_subscriptions::config::Report) {
        self.reads.0.report(subscription, report);
    }

    fn refused(&self, name: &str) -> Option<String> {
        lock(&self.refused).get(name).cloned()
    }
}

/// What the subscriptions say about themselves, for the log.
fn warnings(subscriptions: &[Subscription]) -> Vec<String> {
    #[cfg(feature = "subscriptions")]
    return held().warnings(subscriptions);
    #[cfg(not(feature = "subscriptions"))]
    {
        let _ = subscriptions;
        Vec::new()
    }
}

/// The subscriptions as the Admin API lists them.
pub fn status() -> ours_json::Value {
    #[cfg(feature = "subscriptions")]
    return held().status();
    #[cfg(not(feature = "subscriptions"))]
    ours_json::Value::Array(Vec::new())
}

/// Downloads one subscription, or all of them, now; files are read again.
pub fn update(name: Option<&str>) -> Result<Vec<String>, String> {
    #[cfg(feature = "subscriptions")]
    return held().update(name);
    #[cfg(not(feature = "subscriptions"))]
    {
        let _ = name;
        Err("subscriptions are not built in (features `sub-*`)".to_string())
    }
}

/// What receives a message when the servers of a subscription of `instance` change; never one
/// without subscriptions.
pub fn changes(instance: &ours_kernel::Instance) -> tokio::sync::mpsc::Receiver<()> {
    #[cfg(feature = "subscriptions")]
    if let Some(changes) = instance
        .service::<ours_mod_subscriptions::runtime::Manager>()
        .and_then(|manager| manager.changes())
    {
        return changes;
    }
    #[cfg(not(feature = "subscriptions"))]
    let _ = instance;
    tokio::sync::mpsc::channel(1).1
}

#[cfg(not(feature = "subscriptions"))]
pub fn check_fetch(
    _subscriptions: &[Subscription],
    _config: &ours_api::config::Config,
) -> Result<(), String> {
    Err("subscriptions are not built in (features `sub-*`)".to_string())
}

/// `check --fetch`: downloads every subscription of `loaded` and prints what each holds.
/// `via` reaches an outbound of the configuration, built but not started.
#[cfg(feature = "subscriptions")]
pub fn check_fetch(
    subscriptions: &[Subscription],
    config: &ours_api::config::Config,
) -> Result<(), String> {
    let instance = ours_kernel::Instance::new(config, crate::modules::get())?;
    use ours_mod_subscriptions::config::Source;
    use ours_mod_subscriptions::runtime::{Reach, get, read};
    use std::sync::Arc;
    let reach = Reach {
        table: Arc::clone(instance.dial_table()),
        dialers: Arc::new(ours_mod_dial::Factory),
        dns: Some(Arc::clone(instance.dns_cell())),
        tls: instance
            .service::<ours_tls_options::Tls>()
            .map(|tls| ours_tls_options::Tls::clone(&tls))
            .ok_or("the certificate store is not built in")?,
        cache: None,
        clock: instance
            .service::<ours_clock::Clock>()
            .map(|clock| ours_clock::Clock::clone(&clock))
            .unwrap_or_default(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("start runtime: {error}"))?;
    let mut failed = 0;
    for subscription in subscriptions {
        let name = &subscription.name;
        let result = match &subscription.source {
            Source::File(path) => {
                std::fs::read(path).map_err(|error| format!("read {path}: {error}"))
            }
            Source::Remote(_) => runtime
                .block_on(get(subscription, &reach, "", ""))
                .and_then(|downloaded| {
                    downloaded.content.ok_or_else(|| "not modified".to_string())
                }),
        };
        match result.and_then(|content| read(&content, &crate::modules::has_outbound)) {
            Ok((servers, groups, format, skipped)) => {
                println!("{name}: {} servers ({format})", servers.len());
                for server in &servers {
                    println!(
                        "  {}",
                        if server.name.is_empty() {
                            "(unnamed)"
                        } else {
                            &server.name
                        }
                    );
                }
                for group in &groups {
                    println!("  group {}: {} members", group.name, group.members.len());
                }
                for (label, reason) in &skipped {
                    println!("  skipped {label}: {reason}");
                }
            }
            Err(error) => {
                failed += 1;
                println!("{name}: {error}");
            }
        }
    }
    if failed > 0 {
        Err(format!(
            "{failed} of {} subscriptions failed",
            subscriptions.len()
        ))
    } else {
        Ok(())
    }
}
