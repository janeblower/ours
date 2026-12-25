//! Loads the native YAML configuration.
//!
//! The document is checked against the native schema — names, references — and each section,
//! entity and block goes to the module that owns it through [`Decoders`]; what they decode is the
//! [`Config`] the runtime takes. Errors point to a line and column of the YAML file.

mod dns;
mod edit;
mod entity;
mod rules;
mod schema;
mod tree;
mod version;
mod view;

pub use ours_api::config::{Config, Decoders};
use ours_yaml as yaml;

pub use edit::{
    block, expand, fragment, insert, move_object, object_fragment, objects, path_text, place,
    position, remove, remove_item, replace, replace_object, set,
};
pub use schema::json_schema;
pub use tree::{Origin, Segment};
pub use view::runtime;

pub use yaml::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Loads a native configuration.
pub fn load(source: &str, decoders: &Decoders) -> Result<Config> {
    Ok(load_with(source, decoders)?.config)
}

/// Loads a native configuration with where each of its objects was written.
pub fn load_located(source: &str, decoders: &Decoders) -> Result<(Config, Vec<Origin>)> {
    let loaded = load_with(source, decoders)?;
    Ok((loaded.config, loaded.origins))
}

/// A loaded configuration, with what the load has to say about it.
#[derive(Clone, Debug)]
pub struct Loaded {
    pub config: Config,
    /// Where each object was written.
    pub origins: Vec<Origin>,
    /// What loaded but may not be what was meant: empty groups, servers left out.
    pub warnings: Vec<String>,
}

/// Loads a native configuration, with where its objects were written and the load's warnings.
pub fn load_with(source: &str, decoders: &Decoders) -> Result<Loaded> {
    let mut document = yaml::parse(source)?;
    environment(&mut document)?;
    server_references(&mut document);
    // An empty file is more likely a wrong path or a template that wrote nothing than a
    // configuration missing its `route`.
    if matches!(document.value, ours_json::Value::Null) {
        return Err(Error::new("the configuration is empty"));
    }
    entity::lower(document, decoders).map_err(|error| native_names(error, source, decoders))
}

/// Names the servers of the document's subscriptions as they are named now: one may have been
/// written with marks that names no longer keep.
fn server_references(document: &mut ours_json::Node) {
    fn rename(node: &mut ours_json::Node, subscriptions: &[String]) {
        match &mut node.value {
            ours_json::Value::String(text) => {
                if let Some((subscription, _)) = text.split_once(tree::SUBSCRIPTION_SEPARATOR)
                    && subscriptions.iter().any(|known| known == subscription)
                {
                    *text = ours_config::server_name(text);
                }
            }
            ours_json::Value::Object(members) => members
                .iter_mut()
                .for_each(|member| rename(&mut member.value, subscriptions)),
            ours_json::Value::Array(items) => {
                items
                    .iter_mut()
                    .for_each(|item| rename(item, subscriptions));
            }
            _ => {}
        }
    }
    let ours_json::Value::Object(sections) = &document.value else {
        return;
    };
    let subscriptions: Vec<String> = sections
        .iter()
        .filter(|section| section.key == "subscriptions")
        .filter_map(|section| match &section.value.value {
            ours_json::Value::Object(members) => Some(members),
            _ => None,
        })
        .flatten()
        .map(|subscription| subscription.key.clone())
        .collect();
    if !subscriptions.is_empty() {
        rename(document, &subscriptions);
    }
}

/// Puts the variable in place of a value written as `${NAME}`, so that secrets can stay out of the
/// file. Only the configuration's own text: what a subscription brings is not read here, or a
/// server could have the environment sent to it.
fn environment(node: &mut ours_json::Node) -> Result<()> {
    match &mut node.value {
        ours_json::Value::String(text) => {
            if let Some(name) = variable(text) {
                *text = std::env::var(name).map_err(|_| {
                    Error::at_span(
                        node.span,
                        format!("`${{{name}}}`: the environment has no such variable"),
                    )
                })?;
            }
        }
        ours_json::Value::Object(members) => {
            for member in members {
                environment(&mut member.value)?;
            }
        }
        ours_json::Value::Array(items) => {
            for item in items {
                environment(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The name of the variable a value written as `${NAME}` takes.
fn variable(text: &str) -> Option<&str> {
    text.strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .filter(|name| {
            name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// The variables of the environment `source` takes values from; none when it does not parse.
pub fn variables(source: &str) -> Vec<String> {
    fn walk(node: &ours_json::Node, names: &mut Vec<String>) {
        match &node.value {
            ours_json::Value::String(text) => names.extend(variable(text).map(str::to_string)),
            ours_json::Value::Object(members) => {
                members.iter().for_each(|member| walk(&member.value, names))
            }
            ours_json::Value::Array(items) => items.iter().for_each(|item| walk(item, names)),
            _ => {}
        }
    }
    let mut names = Vec::new();
    if let Ok(document) = yaml::parse(source) {
        walk(&document, &mut names);
    }
    names
}

/// A module decodes its block in the shape the runtime takes, whose field names are not all the
/// ones written: an unknown field it finds is told again with the names the schema allows there.
fn native_names(mut error: Error, source: &str, decoders: &Decoders) -> Error {
    let Some(key) = error
        .message
        .strip_prefix("unknown field `")
        .and_then(|rest| rest.split_once('`'))
        .map(|(key, _)| key.to_string())
    else {
        return error;
    };
    let (Some(span), Ok(document)) = (error.span, yaml::parse(source)) else {
        return error;
    };
    let names = key_path(&document, span.start, &mut Vec::new())
        .and_then(|path| schema::names_at(decoders, &path[..path.len() - 1]));
    error.message = match names {
        Some(names) => ours_codec::suggest::unknown_field(
            "",
            &key,
            &names.iter().map(String::as_str).collect::<Vec<_>>(),
        ),
        None => format!("unknown field `{key}`"),
    };
    error
}

/// The path to the key written at `offset`.
fn key_path(
    node: &ours_json::Node,
    offset: usize,
    path: &mut Vec<Segment>,
) -> Option<Vec<Segment>> {
    match &node.value {
        ours_json::Value::Object(members) => members.iter().find_map(|member| {
            path.push(Segment::key(&member.key));
            let found = if member.key_span.start == offset {
                Some(path.clone())
            } else {
                key_path(&member.value, offset, path)
            };
            path.pop();
            found
        }),
        ours_json::Value::Array(items) => items.iter().enumerate().find_map(|(index, item)| {
            path.push(Segment::Index(index));
            let found = key_path(item, offset, path);
            path.pop();
            found
        }),
        _ => None,
    }
}

/// The page for those coming from another configuration format, which errors on its constructs
/// point to.
pub const MIGRATION: &str = "docs/usage/migration.md";

/// What to tell of a file in another configuration format: a JSON document that lists its
/// `inbounds` or `outbounds`. `None` for anything else.
pub fn foreign_format(source: &[u8]) -> Option<String> {
    let document = ours_json::parse(source).ok()?;
    let ours_json::Value::Object(members) = &document.value else {
        return None;
    };
    members
        .iter()
        .any(|member| matches!(member.key.as_str(), "inbounds" | "outbounds") && matches!(member.value.value, ours_json::Value::Array(_)))
        .then(|| format!("this is a configuration in another format: this one is YAML, with inbounds and outbounds as mappings by name and the protocol as the key of its block; see {MIGRATION}"))
}

/// Whether a configuration file is in the native format, by its name.
pub fn is_native_path(path: &std::path::Path) -> bool {
    matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("yaml" | "yml")
    )
}
