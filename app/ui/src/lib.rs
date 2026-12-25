//! The Admin API of a running process and the browser dashboard served next to it.
//!
//! Without the `api` feature the crate keeps only uninhabited stand-ins, so the binary builds
//! the same way and `--dashboard` reports that this build has no API.
use std::collections::HashMap;

use options::{AdminOptions, AdminUser};
use ours_api::Metadata;
use ours_api::config::Config;
use ours_kernel::Modules;

pub mod options;

#[cfg(feature = "api")]
mod api;
#[cfg(feature = "api")]
mod auth;
#[cfg(feature = "api")]
mod clients;
#[cfg(feature = "api")]
mod history;
#[cfg(feature = "api")]
mod http;
#[cfg(feature = "api")]
mod people;
#[cfg(feature = "api")]
mod positions;
#[cfg(feature = "api")]
mod preview;
#[cfg(feature = "api")]
pub use api::{Request, State};
#[cfg(all(feature = "api", feature = "fuzzing"))]
pub use http::fuzz;
#[cfg(feature = "api")]
pub use http::{Requests, listen};

#[cfg(not(feature = "api"))]
mod disabled;
#[cfg(not(feature = "api"))]
pub use disabled::{Request, Requests, State, listen};

/// The `admin` section, which the binary reads to serve this API: changing it rebuilds nothing.
pub const MODULE: ours_api::Module = ours_api::Module {
    name: "admin",
    requires: &[],
    provides: &[
        ours_api::Provide::Section {
            key: "admin",
            kind: None,
            decode: |node, _| ours_api::config::Decoded::of::<AdminOptions>(node),
        },
        ours_api::Provide::Schema {
            name: "admin",
            schema: |_| {
                use ours_config::schema::{block, fields_of, list_of, with};
                with(
                    fields_of::<AdminOptions>(&["users"]),
                    &[("users", list_of(block(fields_of::<AdminUser>(&[]))))],
                )
            },
        },
    ],
};

/// What the clients module answered, and what the configuration that runs must become.
pub struct Clients {
    pub value: ours_json::Value,
    pub warnings: Vec<String>,
    /// The YAML to apply and save.
    pub source: Option<String>,
    /// A file the configuration reads was changed, with what it held: the same YAML is applied
    /// again, and if it cannot be the file is put back.
    pub file: Option<(std::path::PathBuf, String)>,
}

/// A line of the log.
#[derive(Clone, Debug)]
pub struct Event {
    /// Grows with each line of this process.
    pub id: u64,
    pub time: std::time::SystemTime,
    pub level: String,
    pub message: String,
}

/// Where a DNS query would go: the rules it met, what decided, and the upstream, `None` for a
/// query that is refused.
pub struct Explained {
    /// The type as its name.
    pub query_type: String,
    pub trace: Vec<ours_api::route::Traced>,
    /// The index of the rule that decided; `None` for `dns.final`.
    pub rule: Option<usize>,
    pub upstream: Option<String>,
    /// The rule or the upstream leaves the filter out.
    pub skip_adblock: bool,
}

/// What the binary lends the API: the parts that depend on the protocols it was built with.
pub trait Host {
    fn modules(&self) -> &Modules;
    /// The build the API reports itself as.
    fn version(&self) -> String;
    /// The connection the route simulator should walk the rules with.
    fn explain(
        &self,
        options: &Config,
        flags: &HashMap<String, String>,
    ) -> Result<Metadata, String>;
    /// Where the DNS query of `flags` would go by the rules of `instance`; nothing is asked.
    fn explain_dns(
        &self,
        instance: &ours_kernel::Instance,
        options: &Config,
        flags: &HashMap<String, String>,
    ) -> Result<Explained, String>;
    /// The address the API is served on.
    fn listening(&self) -> String;
    /// The address it would be served on with `options`; empty when a restart would turn it off.
    fn listen(&self, options: &Config) -> String;
    /// Recent log events, newest first: warnings and errors stay longer than the rest.
    fn events(&self) -> Vec<Event>;
    /// Loads a YAML configuration with the servers its subscriptions hold now.
    fn load(&self, source: &str) -> Result<Config, String>;
    /// The subscriptions: source, time, error, servers, what was left out, traffic.
    fn subscriptions(&self) -> ours_json::Value;
    /// Downloads one subscription, or all, now; names those started.
    fn update_subscriptions(&self, name: Option<&str>) -> Result<Vec<String>, String>;
    /// The clients module: `action` (`list`, `add`, `remove`, `enable`, `rekey`, `dns`, `export`,
    /// `generate`, `writable`) with the request's `body`, against the running configuration and
    /// its YAML `source`. A changed `config_file` is written here; a changed YAML comes back to
    /// be applied and saved.
    fn clients(
        &self,
        action: &str,
        body: &ours_json::Value,
        options: &Config,
        source: &str,
    ) -> Result<Clients, String>;
    /// Switches `instance` to `next` together with what follows the configuration outside it;
    /// on an error what ran keeps running.
    fn apply<'a>(
        &'a self,
        next: &'a Config,
        instance: &'a mut ours_kernel::Instance,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<ours_kernel::Reloaded, String>> + 'a>>;
}

/// The configuration that runs and the YAML it was loaded from.
#[derive(Clone)]
pub struct Running {
    pub options: Config,
    pub source: String,
}
