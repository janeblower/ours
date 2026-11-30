//! Building outbounds as the native schema writes them.
#![allow(
    dead_code,
    reason = "each subscription format uses part of the builder"
)]

use ours_json::{Member, Node, Number, Value};

/// An object built member by member; members set to nothing are left out.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Object(Vec<Member>);

impl Object {
    pub fn new() -> Object {
        Object(Vec::new())
    }

    pub fn set(mut self, key: &str, value: Value) -> Object {
        self.0.retain(|member| member.key != key);
        self.0.push(Member::new(key, value));
        self
    }

    pub fn insert(&mut self, key: &str, value: Value) {
        self.0.retain(|member| member.key != key);
        self.0.push(Member::new(key, value));
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<Value> {
        let index = self.0.iter().position(|member| member.key == key)?;
        Some(self.0.remove(index).value.value)
    }

    /// A string, left out when empty.
    pub fn string(self, key: &str, value: &str) -> Object {
        if value.is_empty() {
            self
        } else {
            self.set(key, Value::String(value.to_string()))
        }
    }

    /// A number, left out when zero.
    pub fn number(self, key: &str, value: impl Into<i64>) -> Object {
        let value = value.into();
        if value == 0 {
            self
        } else {
            self.set(key, Value::Number(Number::from(value)))
        }
    }

    /// A flag, left out when off.
    pub fn flag(self, key: &str, value: bool) -> Object {
        if value {
            self.set(key, Value::Bool(true))
        } else {
            self
        }
    }

    /// A list of strings, left out when empty.
    pub fn strings(self, key: &str, values: &[String]) -> Object {
        if values.is_empty() {
            self
        } else {
            self.set(key, strings(values))
        }
    }

    /// A nested object, left out when absent.
    pub fn object(self, key: &str, value: Option<Object>) -> Object {
        match value {
            Some(object) => self.set(key, object.into_value()),
            None => self,
        }
    }

    /// A block that is on by being there, left out when absent.
    pub fn block(self, key: &str, value: Option<Object>) -> Object {
        match value {
            Some(object) => self.set(key, object.into_block()),
            None => self,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_value(self) -> Value {
        Value::Object(self.0)
    }

    /// The object as a block: one without members is `key:` alone.
    pub fn into_block(self) -> Value {
        if self.0.is_empty() {
            Value::Null
        } else {
            Value::Object(self.0)
        }
    }
}

/// The `transport` block: its kind and the members under it.
#[derive(Clone, Debug, PartialEq)]
pub struct Transport {
    pub kind: &'static str,
    pub options: Object,
}

impl Transport {
    pub fn new(kind: &'static str, options: Object) -> Transport {
        Transport { kind, options }
    }
}

/// One server as the native schema writes an outbound: the protocol block under the protocol's
/// name, then `tls`, `transport`, `dial` and `mux`.
#[derive(Clone, Debug, PartialEq)]
pub struct Outbound {
    kind: &'static str,
    host: String,
    port: u16,
    protocol: Object,
    pub tls: Option<Object>,
    pub transport: Option<Transport>,
    dial: Object,
    mux: Option<(String, Object)>,
    /// The entry of the same subscription it dials through, by tag; empty for none.
    pub detour: String,
}

impl Outbound {
    pub fn new(kind: &'static str, host: &str, port: u16) -> Outbound {
        Outbound {
            kind,
            host: host.to_string(),
            port,
            protocol: Object::new(),
            tls: None,
            transport: None,
            dial: Object::new(),
            mux: None,
            detour: String::new(),
        }
    }

    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Why the server's address cannot be dialed: a colon outside an IPv6 literal or a bracket
    /// would be written out as `[text]:port` and fail only when the configuration loads.
    pub fn address_error(&self) -> Option<&'static str> {
        let host = self.host.as_str();
        if host.is_empty() {
            return Some("the server has no address");
        }
        if host.contains(|c: char| c.is_control() || c.is_whitespace() || "/\\[]".contains(c)) {
            return Some("the server address is not a host name");
        }
        let address = host.split_once('%').map_or(host, |(address, _)| address);
        if host.contains(':') && address.parse::<std::net::Ipv6Addr>().is_err() {
            return Some("the server address is not a host name");
        }
        None
    }

    pub fn host(mut self, host: &str) -> Outbound {
        self.host = host.to_string();
        self
    }

    /// A member of the protocol block, left out when empty.
    pub fn string(mut self, key: &str, value: &str) -> Outbound {
        self.protocol = self.protocol.string(key, value);
        self
    }

    pub fn number(mut self, key: &str, value: impl Into<i64>) -> Outbound {
        self.protocol = self.protocol.number(key, value);
        self
    }

    pub fn flag(mut self, key: &str, value: bool) -> Outbound {
        self.protocol = self.protocol.flag(key, value);
        self
    }

    pub fn strings(mut self, key: &str, values: &[String]) -> Outbound {
        self.protocol = self.protocol.strings(key, values);
        self
    }

    pub fn block(mut self, key: &str, value: Option<Object>) -> Outbound {
        self.protocol = self.protocol.block(key, value);
        self
    }

    pub fn object(mut self, key: &str, value: Option<Object>) -> Outbound {
        self.protocol = self.protocol.object(key, value);
        self
    }

    pub fn tls(mut self, tls: Option<Object>) -> Outbound {
        self.tls = tls;
        self
    }

    pub fn transport(mut self, transport: Option<Transport>) -> Outbound {
        self.transport = transport;
        self
    }

    /// The `mux` block: the multiplexing protocol and its members.
    pub fn mux(mut self, mux: Option<(String, Object)>) -> Outbound {
        self.mux = mux;
        self
    }

    /// Members of the `dial` block.
    pub fn dial(mut self, set: impl FnOnce(Object) -> Object) -> Outbound {
        self.dial = set(self.dial);
        self
    }

    pub fn into_value(self) -> Value {
        let server = match (self.host.contains(':'), self.port) {
            (_, 0) => self.host,
            (true, port) => format!("[{}]:{port}", self.host),
            (false, port) => format!("{}:{port}", self.host),
        };
        let mut protocol = vec![Member::new("server", Value::String(server))];
        protocol.extend(grouped(self.kind, self.protocol.0));
        // `tls`, `transport` and `mux` are written inside the protocol's block, `dial` beside it.
        let mut protocol = Object(protocol).block("tls", self.tls);
        if let Some(transport) = self.transport {
            protocol = protocol.set(
                "transport",
                Object::new()
                    .set(transport.kind, transport.options.into_block())
                    .into_value(),
            );
        }
        if let Some((mux, options)) = self.mux {
            protocol = protocol.set(
                "mux",
                Object::new().set(&mux, options.into_block()).into_value(),
            );
        }
        let mut entity = Object::new().set(self.kind, protocol.into_value());
        if !self.dial.is_empty() {
            let mut dial = self.dial;
            // The shared `tcp` block.
            if let Some(Value::Bool(true)) = dial.remove("tcp_fast_open") {
                dial = dial.set("tcp", Object::new().flag("fast_open", true).into_value());
            }
            entity = entity.set("dial", dial.into_value());
        }
        entity.into_value()
    }
}

/// The protocol's members with those that mean something only together in their block, as the
/// protocol's module reads them.
fn grouped(kind: &str, mut members: Vec<Member>) -> Vec<Member> {
    let mut group = |block: &str, fields: &[(&str, &str)]| {
        let Some(index) = members
            .iter()
            .position(|member| fields.iter().any(|(_, name)| *name == member.key))
        else {
            return;
        };
        let mut inner = Vec::new();
        members.retain(
            |member| match fields.iter().find(|(_, name)| *name == member.key) {
                Some((key, _)) => {
                    inner.push(Member::new(*key, member.value.value.clone()));
                    false
                }
                None => true,
            },
        );
        members.insert(
            index.min(members.len()),
            Member::new(block, Value::Object(inner)),
        );
    };
    match kind {
        "hysteria" => group(
            "hop",
            &[("ports", "server_ports"), ("interval", "hop_interval")],
        ),
        "hysteria2" => group(
            "hop",
            &[
                ("ports", "server_ports"),
                ("interval", "hop_interval"),
                ("interval_max", "hop_interval_max"),
            ],
        ),
        "anytls" => group(
            "idle_session",
            &[
                ("check_interval", "idle_session_check_interval"),
                ("timeout", "idle_session_timeout"),
                ("min", "min_idle_session"),
            ],
        ),
        _ => {}
    }
    // `relay: native | quic | stream`: one choice where sing-box has a mode and a flag.
    if kind == "tuic" {
        let stream = members
            .iter()
            .position(|member| member.key == "udp_over_stream")
            .map(|at| members.remove(at))
            .is_some_and(|member| matches!(member.value.value, Value::Bool(true)));
        let mode = members
            .iter()
            .position(|member| member.key == "udp_relay_mode")
            .map(|at| members.remove(at).value.value);
        match (stream, mode) {
            (true, _) => members.push(Member::new("relay", Value::String("stream".to_string()))),
            (false, Some(mode)) => members.push(Member::new("relay", mode)),
            (false, None) => {}
        }
    }
    // hysteria's obfuscation password as `obfs: {xplus: {password}}`.
    if kind == "hysteria"
        && let Some(member) = members.iter_mut().find(|member| member.key == "obfs")
    {
        let password = member.value.value.clone();
        member.value = Node::new(Value::Object(vec![Member::new(
            "xplus",
            Value::Object(vec![Member::new("password", password)]),
        )]));
    }
    // `obfs: {type: <kind>, …}` as `obfs: {<kind>: {…}}`.
    if kind == "hysteria2"
        && let Some(member) = members.iter_mut().find(|member| member.key == "obfs")
        && let Value::Object(fields) = &member.value.value
    {
        let kind = fields
            .iter()
            .find(|field| field.key == "type")
            .and_then(|field| text(&field.value.value))
            .unwrap_or_default();
        let rest: Vec<Member> = fields
            .iter()
            .filter(|field| field.key != "type")
            .cloned()
            .collect();
        let rest = if rest.is_empty() {
            Value::Null
        } else {
            Value::Object(rest)
        };
        member.value = Node::new(Value::Object(vec![Member::new(&kind, rest)]));
    }
    if kind == "shadowsocks"
        && let Some(index) = members.iter().position(|member| member.key == "plugin")
    {
        let options = members
            .iter()
            .position(|member| member.key == "plugin_opts")
            .map(|at| members.remove(at).value.value)
            .unwrap_or(Value::Null);
        let name = text(&members[index].value.value).unwrap_or_default();
        members[index].value = Node::new(Value::Object(vec![Member::new(&name, options)]));
    }
    if kind == "vless"
        && let Some(cipher) = members
            .iter()
            .position(|member| member.key == "encryption_cipher")
            .map(|at| members.remove(at))
    {
        let key = members
            .iter()
            .position(|member| member.key == "encryption")
            .map(|at| members.remove(at).value.value)
            .unwrap_or(Value::Null);
        members.push(Member::new(
            "encryption",
            Value::Object(vec![
                Member::new("key", key),
                Member::new("cipher", cipher.value.value),
            ]),
        ));
    }
    members
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        _ => None,
    }
}

pub fn strings(values: &[String]) -> Value {
    Value::Array(
        values
            .iter()
            .map(|value| Node::new(Value::String(value.clone())))
            .collect(),
    )
}
