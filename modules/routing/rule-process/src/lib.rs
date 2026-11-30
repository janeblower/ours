//! The rule conditions that look at the process behind a connection, as sing-box 1.14.4 has
//! them: `process_name`, `process_path`, `process_path_regex`, `user` and `user_id`. The
//! Android-only `package_name` is named here to say so.

use std::collections::HashSet;
use std::sync::Arc;

use ours_api::config::Scope;
use ours_api::route::Needs;
use ours_api::rules::{Condition, Entry, Group, Place, Subject};
use ours_api::{Process, Provide};
use ours_codec::types::Listable;
use ours_codec::{Cx, Result};
use ours_config::error;
use ours_json::{Node, Value};
use regex::Regex;

enum Kind {
    /// The name of an executable holding the socket.
    Name(HashSet<String>),
    Path(HashSet<String>),
    PathRegex(Vec<Regex>),
    /// The user the uid the kernel reports for the socket names.
    User(HashSet<String>),
    UserId(HashSet<u32>),
}

struct Item {
    description: String,
    kind: Kind,
}

impl Condition for Item {
    fn matches(&self, subject: &Subject<'_>) -> bool {
        let Some(process) = subject
            .metadata
            .and_then(|metadata| metadata.learned().process.as_deref())
        else {
            return false;
        };
        self.kind.matches(process)
    }

    fn describe(&self) -> &str {
        &self.description
    }

    fn needs(&self) -> Needs {
        Needs {
            process: true,
            ..Needs::default()
        }
    }
}

impl Kind {
    fn matches(&self, process: &Process) -> bool {
        match self {
            Kind::Name(names) => process
                .paths
                .iter()
                .any(|path| names.contains(ours_net_info::proc::executable_name(path))),
            Kind::Path(paths) => process.paths.iter().any(|path| paths.contains(path)),
            Kind::PathRegex(regexes) => regexes
                .iter()
                .any(|regex| process.paths.iter().any(|path| regex.is_match(path))),
            Kind::User(users) => process
                .user
                .as_ref()
                .is_some_and(|user| users.contains(user)),
            Kind::UserId(ids) => ids.contains(&process.uid),
        }
    }
}

fn list<T: std::fmt::Display>(name: &str, values: &[T]) -> String {
    let joined = values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    match values {
        [only] => format!("{name}={only}"),
        _ => format!("{name}=[{joined}]"),
    }
}

fn values<T: Default + ours_codec::Decode>(node: &Node) -> Result<Vec<T>> {
    Ok(ours_codec::decode_new::<Listable<T>>(node, &mut Cx::new())?.0)
}

fn item(description: String, kind: Kind) -> Result<Arc<dyn Condition>> {
    Ok(Arc::new(Item { description, kind }))
}

fn process_name(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    let names: Vec<String> = values(node)?;
    item(
        list("process_name", &names),
        Kind::Name(names.into_iter().collect()),
    )
}

fn process_path(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    let paths: Vec<String> = values(node)?;
    item(
        list("process_path", &paths),
        Kind::Path(paths.into_iter().collect()),
    )
}

fn process_path_regex(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    let expressions: Vec<String> = values(node)?;
    let regexes = expressions
        .iter()
        .enumerate()
        .map(|(index, expression)| {
            Regex::new(expression).map_err(|problem| {
                error(
                    node.span,
                    format!("process_path_regex: parse expression {index}: {problem}"),
                )
            })
        })
        .collect::<Result<_>>()?;
    // sing-box shortens a long list to its first three, without an ellipsis.
    let description = list(
        "process_path_regex",
        &expressions[..if expressions.len() > 3 {
            3
        } else {
            expressions.len()
        }],
    );
    item(description, Kind::PathRegex(regexes))
}

fn user(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    let names: Vec<String> = values(node)?;
    item(
        list("user", &names),
        Kind::User(names.into_iter().collect()),
    )
}

fn user_id(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    let ids: Vec<u32> = values::<i32>(node)?
        .into_iter()
        .map(|id| id as u32)
        .collect();
    item(
        list("user_id", &ids),
        Kind::UserId(ids.into_iter().collect()),
    )
}

fn android_only(key: &'static str) -> impl Fn(&Node) -> ours_codec::Error {
    move |node| error(node.span, format!("{key}: only supported on Android"))
}

fn package_name(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    Err(android_only("package_name")(node))
}

fn package_name_regex(node: &Node, _: &dyn Scope) -> Result<Arc<dyn Condition>> {
    Err(android_only("package_name_regex")(node))
}

const EVERYWHERE: &[Place] = &[Place::Route, Place::Dns];

fn strings() -> Value {
    ours_config::schema::one_of(vec![
        ours_config::schema::string(),
        ours_config::schema::list_of(ours_config::schema::string()),
    ])
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "rule-process",
    requires: &["router"],
    provides: &[
        Provide::Condition(Entry {
            key: "process_name",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: process_name,
            schema: strings,
        }),
        Provide::Condition(Entry {
            key: "process_path",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: process_path,
            schema: strings,
        }),
        Provide::Condition(Entry {
            key: "process_path_regex",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: process_path_regex,
            schema: strings,
        }),
        Provide::Condition(Entry {
            key: "package_name",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: package_name,
            schema: strings,
        }),
        Provide::Condition(Entry {
            key: "package_name_regex",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: package_name_regex,
            schema: strings,
        }),
        Provide::Condition(Entry {
            key: "user",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: user,
            schema: strings,
        }),
        Provide::Condition(Entry {
            key: "user_id",
            group: Group::Each,
            applies: EVERYWHERE,
            decode: user_id,
            schema: ours_config::schema::any,
        }),
    ],
};
