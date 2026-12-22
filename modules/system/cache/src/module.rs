//! The cache file as a module: the configuration's `cache`, kept open across
//! reloads that leave its options alone.

use ours_api::lock;
use std::sync::{Arc, Mutex};

use ours_api::{Build, Module, Provide, Stage, Unit};
use ours_config::options::CacheFileOptions;

use crate::CacheFile;

pub const MODULE: Module = Module {
    name: "cache",
    requires: &[],
    provides: &[
        Provide::Unit(|| Box::new(Cache::default())),
        Provide::Section {
            key: "cache",
            kind: Some(ours_api::ComponentKind::Cache),
            decode: section,
        },
        Provide::Schema {
            name: "cache",
            schema: crate::options::schema,
        },
    ],
};

/// The `cache` section: the cache file, on by its presence.
fn section(
    node: &ours_json::Node,
    _: &dyn ours_api::config::Scope,
) -> ours_codec::Result<ours_api::config::Decoded> {
    let node = store(node)?;
    if let ours_json::Value::Object(members) = &node.value
        && let Some(member) = members.iter().find(|member| member.key == "enabled")
    {
        return Err(ours_config::error(
            member.key_span,
            "cache: no `enabled` here: the block's presence turns it on",
        ));
    }
    let mut cx = ours_codec::Cx::new();
    cx.exact_names = true;
    let options = CacheFileOptions {
        enabled: true,
        ..ours_codec::decode_new(&node, &mut cx)?
    };
    Ok(ours_api::config::Decoded::new(options))
}

/// `store: [fakeip, rdrc, dns]`: what the cache file keeps, sing-box's `store_*` flags.
fn store(node: &ours_json::Node) -> ours_codec::Result<ours_json::Node> {
    use ours_config as config;
    use ours_json::{Member, Node, Value};
    let mut members = config::members(node, "cache")?;
    for name in ["store_fakeip", "store_rdrc", "store_dns"] {
        if let Some(member) = members.iter().find(|member| member.key == name) {
            return Err(config::error(
                member.key_span,
                format!("`{name}` is `store: [{}]`", &name[6..]),
            ));
        }
    }
    if let Some(index) = members.iter().position(|member| member.key == "store") {
        let store = members.remove(index);
        for (kind, span) in config::strings(&store.value, "store")? {
            if !["fakeip", "rdrc", "dns"].contains(&kind.as_str()) {
                return Err(config::error(
                    span,
                    format!("store: `{kind}`, expected fakeip, rdrc or dns"),
                ));
            }
            members.push(Member {
                key: format!("store_{kind}"),
                key_span: span,
                value: Node {
                    value: Value::Bool(true),
                    span,
                },
            });
        }
    }
    Ok(Node {
        value: Value::Object(members),
        span: node.span,
    })
}

type Running = Arc<Mutex<Option<Arc<CacheFile>>>>;

#[derive(Default)]
struct Cache(Running);

struct Opened {
    running: Running,
    cache: Option<Arc<CacheFile>>,
}

impl Unit for Cache {
    fn build(&self, build: &mut Build<'_>) -> Result<Box<dyn Stage>, String> {
        let running = lock(&self.0).clone();
        let enabled = build
            .section::<CacheFileOptions>("cache")
            .filter(|cache| cache.enabled);
        let cache = match (enabled, running) {
            (None, _) => None,
            // The cache file is opened, created and locked: a check leaves it alone.
            _ if build.checking => None,
            (Some(options), Some(running)) if running.options() == options => Some(running),
            (Some(options), running) => Some(CacheFile::open(options, running.as_deref())?),
        };
        if let Some(cache) = &cache {
            ours_api::cache::publish(build.services, Arc::clone(cache) as _);
        }
        Ok(Box::new(Opened {
            running: Arc::clone(&self.0),
            cache,
        }))
    }

    fn close(&self) {
        if let Some(cache) = &*lock(&self.0) {
            cache.flush();
        }
    }
}

impl Stage for Opened {
    fn commit(mut self: Box<Self>) {
        *lock(&self.running) = self.cache.take();
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let Some(cache) = &self.cache else { return };
        if !lock(&self.running)
            .as_ref()
            .is_some_and(|running| Arc::ptr_eq(running, cache))
        {
            cache.discard();
        }
    }
}
