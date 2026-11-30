//! The modules a binary is built with, checked once: what the kernel builds a configuration
//! through.

use std::sync::Arc;

use ours_api::module::{
    DispatcherFactory, DnsFactory, EndpointFactory, InboundFactory, OutboundFactory,
    RuleSetFactory, RulesFactory,
};
use ours_api::{Extensions, Known, Module, Provide, Unit, unavailable};

pub struct Modules {
    /// Every module after the ones it requires.
    list: Vec<&'static Module>,
    known: &'static [Known],
    extensions: Arc<Extensions>,
}

impl Modules {
    /// Checks `list`: names and keys unique, what a module requires and the points it extends
    /// present, no cycle, one dispatcher. A failure is a fault of the binary, not of a
    /// configuration, and its tests catch it.
    pub fn new(list: &'static [Module]) -> Result<Modules, String> {
        let mut slots: Vec<((&str, &str), &str)> = Vec::new();
        for module in list {
            if list
                .iter()
                .filter(|other| other.name == module.name)
                .count()
                > 1
            {
                return Err(format!("module `{}` is listed twice", module.name));
            }
            for required in module.requires {
                if !list.iter().any(|other| other.name == *required) {
                    return Err(format!(
                        "module `{}` requires `{required}`, which is not built in",
                        module.name
                    ));
                }
            }
            for provide in module.provides {
                let Some(slot) = provide.slot() else { continue };
                if let Some((_, owner)) = slots.iter().find(|(known, _)| *known == slot) {
                    return Err(format!(
                        "modules `{owner}` and `{}` both provide {}",
                        module.name,
                        describe(slot)
                    ));
                }
                slots.push((slot, module.name));
                if let Provide::Extension { point, .. } | Provide::Block { block: point, .. } =
                    provide
                {
                    let opener = list.iter().find(|other| {
                        other
                            .provides
                            .iter()
                            .any(|p| matches!(p, Provide::Point(name) if name == point))
                    });
                    match opener {
                        None => {
                            return Err(format!(
                                "module `{}` extends `{point}`, which no module opens",
                                module.name
                            ));
                        }
                        Some(opener)
                            if opener.name != module.name
                                && !module.requires.contains(&opener.name) =>
                        {
                            return Err(format!(
                                "module `{}` extends `{point}` of `{}` without requiring it",
                                module.name, opener.name
                            ));
                        }
                        Some(_) => {}
                    }
                }
            }
        }
        if !slots.iter().any(|(slot, _)| *slot == ("dispatcher", "")) {
            return Err("no module provides the dispatcher".to_string());
        }
        let list = ordered(list)?;
        let extensions = Arc::new(Extensions::new(&list));
        Ok(Modules {
            list,
            known: &[],
            extensions,
        })
    }

    /// Names the modules of the workspace this binary is built without, for the error a key of
    /// one of them gets.
    pub fn with_known(mut self, known: &'static [Known]) -> Modules {
        self.known = known;
        self
    }

    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.list.iter().map(|module| module.name)
    }

    pub fn has(&self, point: &str, key: &str) -> bool {
        self.provides()
            .any(|provide| provide.slot() == Some((point, key)))
    }

    /// The key as the module that provides it at `point` names it.
    pub fn key(&self, point: &str, key: &str) -> Option<&'static str> {
        self.provides()
            .filter_map(|provide| provide.slot())
            .find(|slot| *slot == (point, key))
            .map(|(_, key)| key)
    }

    pub fn extensions(&self) -> &Arc<Extensions> {
        &self.extensions
    }

    /// What the configuration loader decodes entity blocks with.
    pub fn decoders(&self) -> ours_api::config::Decoders {
        let entries = self
            .provides()
            .filter_map(|provide| match provide {
                Provide::Block { block, key, decode } => Some((*block, *key, *decode)),
                Provide::Inbound { key, decode, .. } => Some(("inbounds", *key, *decode)),
                Provide::Outbound { key, decode, .. } => Some(("outbounds", *key, *decode)),
                Provide::Endpoint { key, decode, .. } => Some(("endpoints", *key, *decode)),
                _ => None,
            })
            .collect();
        let known = self
            .known
            .iter()
            .flat_map(|module| {
                module
                    .provides
                    .iter()
                    .map(|(point, key)| (*point, *key, module.module))
            })
            .collect();
        let blocks = |section: &str, key: &str| {
            self.provides()
                .find_map(|provide| match provide {
                    Provide::Blocks {
                        section: s,
                        key: k,
                        blocks,
                    } if *s == section && *k == key => Some(*blocks),
                    _ => None,
                })
                .unwrap_or(&[])
        };
        let takes = self
            .provides()
            .filter_map(|provide| match provide {
                Provide::Inbound { key, .. } => Some(("inbounds", *key, blocks("inbounds", key))),
                Provide::Outbound { key, .. } => {
                    Some(("outbounds", *key, blocks("outbounds", key)))
                }
                Provide::Endpoint { key, .. } => {
                    Some(("endpoints", *key, blocks("endpoints", key)))
                }
                _ => None,
            })
            .collect();
        let extensions = self.provides().filter_map(Provide::extension).collect();
        let sections = self
            .provides()
            .filter_map(|provide| match provide {
                Provide::Section { key, kind, decode } => Some((*key, *kind, *decode)),
                _ => None,
            })
            .collect();
        own(ours_api::config::Decoders::new(entries, known))
            .with_takes(takes)
            .with_extensions(extensions)
            .with_sections(sections)
            .with_checks(
                self.provides()
                    .filter_map(|provide| {
                        if let Provide::Check(check) = provide {
                            Some(*check)
                        } else {
                            None
                        }
                    })
                    .collect(),
            )
            .with_sources(
                self.provides()
                    .filter_map(|provide| {
                        if let Provide::Source { section, expand } = provide {
                            Some((*section, *expand))
                        } else {
                            None
                        }
                    })
                    .collect(),
            )
            .with_schemas(
                self.provides()
                    .filter_map(|provide| {
                        if let Provide::Schema { name, schema } = provide {
                            Some((*name, *schema))
                        } else {
                            None
                        }
                    })
                    .collect(),
            )
            .with_rule_sets(
                self.provides()
                    .filter_map(|provide| {
                        if let Provide::RuleSet { key, decode } = provide {
                            Some((*key, *decode))
                        } else {
                            None
                        }
                    })
                    .collect(),
            )
    }

    pub(crate) fn inbound(&self, key: &str) -> Result<InboundFactory, String> {
        self.provides()
            .find_map(|provide| match provide {
                Provide::Inbound { key: k, build, .. } if *k == key => Some(*build),
                _ => None,
            })
            .ok_or_else(|| self.missing("inbound", "inbounds", key))
    }

    pub(crate) fn outbound(&self, key: &str) -> Result<OutboundFactory, String> {
        self.provides()
            .find_map(|provide| match provide {
                Provide::Outbound { key: k, build, .. } if *k == key => Some(*build),
                _ => None,
            })
            .ok_or_else(|| self.missing("outbound", "outbounds", key))
    }

    pub(crate) fn endpoint(&self, key: &str) -> Result<EndpointFactory, String> {
        self.provides()
            .find_map(|provide| match provide {
                Provide::Endpoint { key: k, build, .. } if *k == key => Some(*build),
                _ => None,
            })
            .ok_or_else(|| self.missing("endpoint", "endpoints", key))
    }

    pub(crate) fn rule_sets(&self) -> Option<RuleSetFactory> {
        self.provides().find_map(|provide| {
            if let Provide::RuleSets(build) = provide {
                Some(*build)
            } else {
                None
            }
        })
    }

    pub(crate) fn rules(&self) -> Option<RulesFactory> {
        self.provides().find_map(|provide| {
            if let Provide::Rules(build) = provide {
                Some(*build)
            } else {
                None
            }
        })
    }

    pub(crate) fn dns(&self) -> Option<DnsFactory> {
        self.provides().find_map(|provide| {
            if let Provide::Dns(build) = provide {
                Some(*build)
            } else {
                None
            }
        })
    }

    pub(crate) fn dispatcher(&self) -> DispatcherFactory {
        self.provides()
            .find_map(|provide| {
                if let Provide::Dispatcher(build) = provide {
                    Some(*build)
                } else {
                    None
                }
            })
            .expect("checked with the list")
    }

    pub(crate) fn units(&self) -> Vec<Box<dyn Unit>> {
        self.provides()
            .filter_map(|provide| {
                if let Provide::Unit(new) = provide {
                    Some(new())
                } else {
                    None
                }
            })
            .collect()
    }

    /// The error for a section of the configuration no module of this build reads.
    pub(crate) fn section(&self, key: &str) -> Result<(), String> {
        if self.has("sections", key) {
            return Ok(());
        }
        Err(
            match self
                .known
                .iter()
                .find(|module| module.provides.contains(&("sections", key)))
            {
                Some(module) => format!("`{key}` is not built in (feature `{}`)", module.module),
                None => format!("`{key}` is not implemented yet"),
            },
        )
    }

    fn provides(&self) -> impl Iterator<Item = &'static Provide> + '_ {
        self.list.iter().flat_map(|module| module.provides)
    }

    fn missing(&self, kind: &str, point: &str, key: &str) -> String {
        let known: Vec<&str> = self
            .known
            .iter()
            .flat_map(|module| module.provides)
            .filter(|(p, _)| *p == point)
            .map(|(_, k)| *k)
            .collect();
        let available: Vec<&str> = self
            .provides()
            .filter_map(|provide| provide.slot())
            .filter(|(p, _)| *p == point)
            .map(|(_, k)| k)
            .collect();
        let available = if available.is_empty() {
            "(none)".to_string()
        } else {
            available.join(", ")
        };
        format!("{}; available: {available}", unavailable(kind, key, &known))
    }
}

fn describe((point, key): (&str, &str)) -> String {
    if key.is_empty() {
        format!("`{point}`")
    } else {
        format!("`{key}` of `{point}`")
    }
}

/// The modules in an order where each comes after those it requires, otherwise as listed.
fn ordered(list: &'static [Module]) -> Result<Vec<&'static Module>, String> {
    let mut ordered: Vec<&'static Module> = Vec::with_capacity(list.len());
    while ordered.len() < list.len() {
        let ready = list.iter().find(|module| {
            !ordered.iter().any(|done| done.name == module.name)
                && module
                    .requires
                    .iter()
                    .all(|required| ordered.iter().any(|done| done.name == *required))
        });
        match ready {
            Some(module) => ordered.push(module),
            None => {
                let left: Vec<&str> = list
                    .iter()
                    .filter(|module| !ordered.iter().any(|done| done.name == module.name))
                    .map(|module| module.name)
                    .collect();
                return Err(format!(
                    "modules require each other in a cycle: {}",
                    left.join(", ")
                ));
            }
        }
    }
    Ok(ordered)
}

/// Adds what the kernel reads of a configuration itself: the `log`, `reload` and `runtime` sections, the
/// part of `route` that is not rules, and the `reload` block of an inbound or outbound.
pub fn own(decoders: ours_api::config::Decoders) -> ours_api::config::Decoders {
    use ours_api::ComponentKind;
    use ours_api::config::Decoded;
    use ours_api::options::ReloadPolicy;
    use ours_config::options::{LogOptions, ReloadOptions, RouteOptions, RuntimeOptions};
    let policy: ours_api::config::BlockDecoder =
        |node| Ok(Decoded::of::<ReloadPolicy>(node)?.hot());
    decoders
        .and_section("log", Some(ComponentKind::Log), |node, _| {
            Decoded::of::<LogOptions>(node)
        })
        .and_section("reload", None, |node, _| Decoded::of::<ReloadOptions>(node))
        .and_section("runtime", None, |node, _| {
            Decoded::of::<RuntimeOptions>(node)
        })
        .and_section("route", None, |node, _| {
            // What a module owns of `route` reaches it under its own key, never here.
            if let ours_json::Value::Object(members) = &node.value
                && let Some(member) = members
                    .iter()
                    .find(|member| member.key == "default_http_client")
            {
                return Err(ours_config::error(
                    member.key_span,
                    "route: `default_http_client` is not built in (feature `router`)",
                ));
            }
            let mut members = ours_config::members(node, "route")?;
            ours_config::route_dial(&mut members)?;
            Decoded::of::<RouteOptions>(&ours_json::Node {
                value: ours_json::Value::Object(members),
                span: node.span,
            })
        })
        .and_block("reload", "inbound", policy)
        .and_block("reload", "outbound", policy)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ours_api::{
        ConnectionImpact, Dispatch, DispatchControl, Metadata, Routing, Services, Stream,
    };

    use super::*;

    struct Nothing;

    impl Dispatch for Nothing {
        fn route_stream(&self, _stream: Stream, _metadata: Metadata) {}
        fn route_packet(
            &self,
            _conn: Box<dyn ours_api::PacketConn>,
            _metadata: Metadata,
            _idle: std::time::Duration,
        ) {
        }
        fn connect(
            &self,
            _metadata: Metadata,
        ) -> ours_api::BoxFuture<'static, Result<ours_api::Connected, ours_api::route::RejectMethod>>
        {
            unimplemented!()
        }
        fn inject(
            &self,
            _tag: &str,
            _stream: Stream,
            _source: std::net::SocketAddr,
        ) -> std::io::Result<()> {
            unimplemented!()
        }
        fn inject_packet(
            &self,
            _tag: &str,
            _conn: Box<dyn ours_api::PacketConn>,
            _source: std::net::SocketAddr,
        ) -> std::io::Result<()> {
            unimplemented!()
        }
    }

    impl DispatchControl for Nothing {
        fn reload(&self, _routing: Routing) -> (usize, usize) {
            (0, 0)
        }
        fn preview(&self, _routing: &Routing) -> ConnectionImpact {
            ConnectionImpact::default()
        }
        fn rule_set_updated(&self, _tag: &str) -> (usize, usize) {
            (0, 0)
        }
        fn rule_sets_changed(&self) -> &Arc<tokio::sync::Notify> {
            unimplemented!()
        }
    }

    fn dispatcher(_routing: Routing, _services: &mut Services) -> Arc<dyn DispatchControl> {
        Arc::new(Nothing)
    }

    const DISPATCH: Module = Module {
        name: "dispatch",
        requires: &[],
        provides: &[Provide::Dispatcher(dispatcher)],
    };
    const TRANSPORT: Module = Module {
        name: "transport",
        requires: &[],
        provides: &[Provide::Point("transport")],
    };
    const WS: Module = Module {
        name: "ws",
        requires: &["transport"],
        provides: &[Provide::Extension {
            point: "transport",
            key: "ws",
            value: &(),
        }],
    };

    fn check(list: &'static [Module]) -> Result<Vec<&'static str>, String> {
        Modules::new(list).map(|modules| modules.names().collect())
    }

    #[test]
    fn a_module_comes_after_those_it_requires() {
        static LIST: [Module; 3] = [WS, DISPATCH, TRANSPORT];
        assert_eq!(check(&LIST).unwrap(), ["dispatch", "transport", "ws"]);
    }

    #[test]
    fn a_faulty_list_is_refused() {
        static TWICE: [Module; 2] = [DISPATCH, DISPATCH];
        assert_eq!(
            check(&TWICE).unwrap_err(),
            "module `dispatch` is listed twice"
        );
        static MISSING: [Module; 2] = [DISPATCH, WS];
        assert_eq!(
            check(&MISSING).unwrap_err(),
            "module `ws` requires `transport`, which is not built in"
        );
        static UNREQUIRED: [Module; 3] = [
            DISPATCH,
            TRANSPORT,
            Module {
                name: "ws",
                requires: &[],
                provides: &[Provide::Extension {
                    point: "transport",
                    key: "ws",
                    value: &(),
                }],
            },
        ];
        assert_eq!(
            check(&UNREQUIRED).unwrap_err(),
            "module `ws` extends `transport` of `transport` without requiring it"
        );
        static UNOPENED: [Module; 2] = [
            DISPATCH,
            Module {
                name: "ws",
                requires: &[],
                provides: &[Provide::Extension {
                    point: "transport",
                    key: "ws",
                    value: &(),
                }],
            },
        ];
        assert_eq!(
            check(&UNOPENED).unwrap_err(),
            "module `ws` extends `transport`, which no module opens"
        );
        static CLASH: [Module; 4] = [
            DISPATCH,
            TRANSPORT,
            WS,
            Module {
                name: "ws2",
                requires: &["transport"],
                provides: &[Provide::Extension {
                    point: "transport",
                    key: "ws",
                    value: &(),
                }],
            },
        ];
        assert_eq!(
            check(&CLASH).unwrap_err(),
            "modules `ws` and `ws2` both provide `ws` of `transport`"
        );
        static CYCLE: [Module; 3] = [
            DISPATCH,
            Module {
                name: "a",
                requires: &["b"],
                provides: &[],
            },
            Module {
                name: "b",
                requires: &["a"],
                provides: &[],
            },
        ];
        assert_eq!(
            check(&CYCLE).unwrap_err(),
            "modules require each other in a cycle: a, b"
        );
        static NO_DISPATCHER: [Module; 1] = [TRANSPORT];
        assert_eq!(
            check(&NO_DISPATCHER).unwrap_err(),
            "no module provides the dispatcher"
        );
    }

    #[test]
    fn the_same_key_in_different_points_is_no_clash() {
        static LIST: [Module; 2] = [
            DISPATCH,
            Module {
                name: "http",
                requires: &[],
                provides: &[
                    Provide::Section {
                        key: "http",
                        kind: None,
                        decode: |node, _| ours_api::config::Decoded::of::<String>(node),
                    },
                    Provide::Point("http"),
                ],
            },
        ];
        assert!(check(&LIST).is_ok());
    }
}
