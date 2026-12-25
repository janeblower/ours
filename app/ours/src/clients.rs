//! `ours client` and the Admin API's clients: the `clients` module over the configuration this
//! process reads, and the files its changes go to.

use std::path::Path;

use ours_api::config::Config;
use ours_json::Value;
use ours_mod_clients::{Change, Reply};

pub const USAGE: &str = "       ours client list [-c config.yaml]
       ours client add <endpoint> [--name <name>] [--host <host>] [--format wg|awg|qr|sing-box|xray|json]
       ours client add <inbound> --name <name> [--host <host>] [--format links|subscription|qr|json]
       ours client remove <endpoint> <name|public-key> | <inbound> <user>
       ours client export <endpoint> <name> [--host <host>] [--format ...] | <inbound> [<user>] [--host <host>] [--format links|subscription|qr|json]
       ours client export --format subscription [--host <host>]   every inbound with links";

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members
            .iter()
            .find(|member| member.key == key)
            .map(|member| &member.value.value),
        _ => None,
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    match get(value, key) {
        Some(Value::String(text)) => text,
        _ => "",
    }
}

use ours_mod_clients::wans;

/// The WireGuard format asked for, or `awg` when plain WireGuard cannot reach the endpoint.
fn wireguard_format(value: &Value, format: Option<&str>) -> Result<String, String> {
    let formats = get(value, "formats").ok_or("no formats")?;
    let format = format.unwrap_or(if get(formats, "wg").is_some() {
        "wg"
    } else {
        "awg"
    });
    if format == "json" {
        return Ok(ours_json::to_string_pretty(value));
    }
    if format == "qr" && get(value, "has_key") == Some(&Value::Bool(false)) {
        return Err("--format qr: the private key was shown only when it was made, and without it a code connects nothing".into());
    }
    match get(formats, format) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(get(value, "unavailable")
            .map(|unavailable| text(unavailable, format))
            .filter(|why| !why.is_empty())
            .map_or_else(
                || format!("--format {format}: wg, awg, qr, sing-box, xray or json"),
                str::to_string,
            )),
    }
}

fn links_format(value: &Value, format: Option<&str>) -> Result<String, String> {
    let Some(Value::Array(links)) = get(value, "links") else {
        return Err("no links".into());
    };
    match format.unwrap_or("links") {
        "links" => Ok(links
            .iter()
            .map(|link| text(&link.value, "link").to_string() + "\n")
            .collect()),
        "subscription" => Ok(text(value, "subscription").to_string() + "\n"),
        "qr" if links.len() == 1 => Ok(text(&links[0].value, "qr").to_string()),
        "qr" => Err("--format qr: one link at a time; name the user".into()),
        "json" => Ok(ours_json::to_string_pretty(value)),
        other => Err(format!("--format {other}: links, subscription, qr or json")),
    }
}

fn print_list(value: &Value) {
    let Value::Array(entries) = value else { return };
    for entry in entries {
        let entry = &entry.value;
        let file = text(entry, "config_file");
        println!(
            "{} ({}){}",
            text(entry, "tag"),
            text(entry, "type"),
            if file.is_empty() {
                String::new()
            } else {
                format!(", {file}")
            }
        );
        if let Some(Value::String(why)) = get(entry, "writable") {
            println!("  {why}");
        }
        let Some(Value::Array(clients)) = get(entry, "clients") else {
            continue;
        };
        for client in clients {
            let client = &client.value;
            let addresses = match get(client, "addresses") {
                Some(Value::Array(addresses)) => addresses
                    .iter()
                    .filter_map(|address| {
                        if let Value::String(text) = &address.value {
                            Some(text.as_str())
                        } else {
                            None
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => String::new(),
            };
            let name = Some(text(client, "name"))
                .filter(|name| !name.is_empty())
                .unwrap_or("-");
            let off = match get(client, "enabled") {
                Some(Value::Bool(false)) => "\tdisabled",
                _ => "",
            };
            println!("  {name}\t{}\t{addresses}{off}", text(client, "public_key"));
        }
    }
}

/// `ours client ...` against the configuration file `path`, as loaded into `config`.
pub fn run(
    action: &str,
    positional: &[String],
    flags: &std::collections::HashMap<String, String>,
    config: &Config,
    source: &str,
    path: Option<&Path>,
) -> Result<(), String> {
    let format = flags.get("format").map(String::as_str);
    let host = flags.get("host").map(String::as_str);
    let warn = |reply: &Reply| {
        reply
            .warnings
            .iter()
            .for_each(|warning| eprintln!("WARN {warning}"))
    };
    let output = match (action, positional) {
        ("list", []) => {
            print_list(&ours_mod_clients::list(config));
            return Ok(());
        }
        ("add", [tag]) => {
            let name = flags.get("name").map_or("", String::as_str);
            let reply = ours_mod_clients::add(config, source, tag, name, host, &wans())?;
            warn(&reply);
            let peer = get(&reply.value, "formats").is_some();
            let output = match peer {
                true => wireguard_format(&reply.value, format)?,
                false => links_format(&reply.value, format)?,
            };
            let change = reply
                .change
                .as_ref()
                .expect("an added client changes the peers");
            save(change, path, || print_output(&output))?;
            let once = match peer {
                true => "; the private key is shown only now",
                false => "",
            };
            eprintln!(
                "{}{once}. Reload the running ours (SIGHUP) to apply.",
                saved(change)
            );
            return Ok(());
        }
        ("remove", [tag, who]) => {
            let reply = ours_mod_clients::remove(config, source, tag, who)?;
            let change = reply
                .change
                .as_ref()
                .expect("a removed client changes the peers");
            save(change, path, || Ok(()))?;
            eprintln!(
                "{}. Reload the running ours (SIGHUP) to apply.",
                saved(change)
            );
            return Ok(());
        }
        ("export", [tag, rest @ ..]) if rest.len() <= 1 => {
            let reply = ours_mod_clients::export(
                config,
                tag,
                rest.first().map(String::as_str),
                host,
                None,
                &wans(),
            )?;
            warn(&reply);
            if get(&reply.value, "formats").is_some() {
                wireguard_format(&reply.value, format)?
            } else {
                links_format(&reply.value, format)?
            }
        }
        ("export", []) => {
            let reply = ours_mod_clients::export(config, "", None, host, None, &wans())?;
            warn(&reply);
            links_format(&reply.value, format.or(Some("subscription")))?
        }
        _ => return Err(format!("usage:\n{USAGE}")),
    };
    print_output(&output)
}

/// Writes a change that loads, after `show`: a peer whose key nobody got is useless.
fn save(
    change: &Change,
    path: Option<&Path>,
    show: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if let Change::Source(text) = change {
        crate::subscriptions::load(text).map_err(|error| {
            format!(
                "the change is not saved, the configuration would not load with it: {}; edit the clients in the file",
                error.located(text.as_bytes())
            )
        })?;
    }
    show()?;
    ours_mod_clients::persist(change, path)
}

fn print_output(output: &str) -> Result<(), String> {
    match output.ends_with('\n') {
        true => crate::log::out(output.as_bytes()),
        false => crate::log::out(format!("{output}\n").as_bytes()),
    }
}

fn saved(change: &Change) -> String {
    match change {
        Change::File { path, .. } => format!("written to {}", path.display()),
        Change::Source(_) => "written to the configuration".to_string(),
    }
}

fn field<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    Some(text(body, key)).filter(|value| !value.is_empty())
}

/// The Admin API's clients: a changed `config_file` is written here, a changed YAML goes back.
pub fn api(
    action: &str,
    body: &Value,
    config: &Config,
    source: &str,
) -> Result<ui::Clients, String> {
    let tag = field(body, "tag").unwrap_or("");
    let host = field(body, "host");
    let client = || field(body, "client").ok_or("missing string: client");
    let answer = |value| Reply {
        value,
        change: None,
        warnings: Vec::new(),
    };
    let reply = match action {
        "list" => answer(ours_mod_clients::list(config)),
        "writable" => answer(ours_mod_clients::list_writable(config, tag)?),
        "generate" => match text(body, "for") {
            "reality" => answer(ours_mod_clients::reality()?),
            _ => return Err("generate: expected reality".into()),
        },
        "add" => ours_mod_clients::add(config, source, tag, text(body, "name"), host, &wans())?,
        "remove" => ours_mod_clients::remove(config, source, tag, client()?)?,
        "enable" => {
            let Some(Value::Bool(enabled)) = get(body, "enabled") else {
                return Err("missing boolean: enabled".into());
            };
            ours_mod_clients::enable(config, source, tag, client()?, *enabled)?
        }
        "rekey" => ours_mod_clients::rekey(config, source, tag, client()?, host, &wans())?,
        "dns" => match get(body, "dns") {
            Some(Value::String(_) | Value::Null) => {
                ours_mod_clients::set_dns(config, source, tag, text(body, "dns"))?
            }
            _ => return Err("missing string: dns".into()),
        },
        "export" => ours_mod_clients::export(
            config,
            tag,
            field(body, "name"),
            host,
            field(body, "private_key"),
            &wans(),
        )?,
        other => return Err(format!("unknown clients action `{other}`")),
    };
    let mut clients = ui::Clients {
        value: reply.value,
        warnings: reply.warnings,
        source: None,
        file: None,
    };
    match reply.change {
        None => {}
        Some(Change::Source(text)) => clients.source = Some(text),
        Some(change @ Change::File { .. }) => {
            ours_mod_clients::persist(&change, None)?;
            if let Change::File { path, previous, .. } = change {
                clients.file = Some((path, previous));
            }
        }
    }
    Ok(clients)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_that_does_not_load_leaves_the_file() {
        let path =
            std::env::temp_dir().join(format!("ours-client-save-{}.yaml", std::process::id()));
        std::fs::write(&path, "log: {}\n").unwrap();
        let change = Change::Source("log: {}\nendpoints: - - x\n".into());
        let mut shown = false;
        let error = save(&change, Some(&path), || {
            shown = true;
            Ok(())
        })
        .unwrap_err();
        let kept = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(
            error.contains("not saved") && error.contains("2:"),
            "{error}"
        );
        assert_eq!(kept, "log: {}\n");
        assert!(!shown, "the key of a peer that is not saved is not shown");
    }
}
