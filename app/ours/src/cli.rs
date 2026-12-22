//! The command line around the configuration: help, `version`, and the commands that read no
//! configuration (`generate`, `rule-set`), with their flags parsed here.

use std::collections::HashMap;

/// Each command, what it does, and its usage.
const COMMANDS: &[(&str, &str, &str)] = &[
    ("run", "Run the proxy", "ours run [config.yaml | -c config.yaml | -C directory] [-D directory] [--watch] [--dashboard 127.0.0.1:9090]
         [--cpus auto|0,1,...] [--cpu-affinity pin|none] [--shards N]

  -c, --config <file>            the configuration (default config.yaml; `-` reads it from stdin)
  -C, --config-directory <dir>   a directory holding the one YAML configuration
  -D, --directory <dir>          the working directory, created if missing
      --watch                    reload when the configuration files change
      --dashboard <address>      serve the Admin API and the dashboard there
      --cpus, --cpu-affinity, --shards   override the `runtime` section"),
    ("check", "Check the configuration", "ours check [config.yaml | -c config.yaml | -C directory] [--diff <other.yaml> | --view [--secrets] | --fetch]

  builds every component without opening anything
      --diff <file>   what a reload to that configuration would change
      --view          the options as the dashboard shows them, as JSON, passwords and keys left out
      --secrets       with --view: keep them
      --fetch         download the subscriptions and print what they hold"),
    ("explain", "Show where a connection or a DNS query would go", "ours explain --inbound <tag> --destination <host:port> [--network tcp|udp] [--source <ip:port>]
             [--protocol <name>] [--domain <name>] [--client <name>] [--user <name>]
             [--resolved <ip>[,<ip>...]]
ours explain --dns <domain> [--type A|AAAA|<type>] [--inbound <tag>] [--source <ip:port>]"),
    ("format", "Check the configuration and tidy its whitespace", "ours format [config.yaml | -c config.yaml] [-w]

  prints the configuration with trailing whitespace, runs of blank lines and line endings
  tidied; comments, order and indentation stay as written
  -w, --write   write the result back to the file instead of printing it"),
    ("schema", "Print the JSON Schema of the YAML configuration", "ours schema [output.json]"),
    ("generate", "Generate keys, UUIDs, random bytes and password hashes", "ours generate uuid
ours generate rand <length> [--base64 | --hex]
ours generate reality-keypair
ours generate mldsa65-keypair
ours generate wg-keypair
ours generate tls-keypair <server_name> [--months N]
ours generate password-hash

  password-hash reads the password twice without echo at a terminal, otherwise the first line
  of stdin, and prints its argon2id hash for `password_hash` of `admin.users`"),
    ("rule-set", "Compile, decompile, convert and match rule-set files", "ours rule-set compile [-o output.srs] <source.json | stdin>
ours rule-set decompile [-o output.json] <binary.srs | stdin>
ours rule-set convert -t adguard [-o output.srs] <filter.txt | stdin>
ours rule-set convert -t dat --category <code>... [-o output.srs] <geosite.dat | geoip.dat>
ours rule-set match [-f source|binary|dat] [--category <code>...] <path> <domain | IP address>

  the format follows from the file's extension: .json source, .srs binary, .dat dat
  --category is a code of a geosite or geoip file as Xray writes it after `geosite:` and
  `geoip:`: cn, google@cn (domains having every attribute), !cn (addresses outside); repeat it
  to take several"),
    ("tools", "Fetch a URL or connect to an address through an outbound", "ours tools fetch [-o outbound] <url>...
ours tools connect [-o outbound] [-n tcp|udp] <host:port>

  the outbounds come from the configuration (-c, -C, -D as for run); without one, a direct
  connection is made
  -o, --outbound <tag>   the outbound or group to go through (default: route.final)
  -n, --network <name>   tcp (default) or udp; connect copies stdin to the connection and the
                         connection to stdout"),
    ("client", "Manage WireGuard peers and share links", "ours client list|add|remove|export ...   (ours client help)"),
    ("clean", "Remove the tables, rules and routes a stopped process left", "ours clean [config.yaml | -c config.yaml]

  removes what auto_nft and the tun inbound write, after a crash or SIGKILL; the configuration
  names the tables and rule priorities, the defaults otherwise. Refuses while ours runs in the
  same network namespace. `run` does the same on start when it runs alone there and its own
  tables are left, except for the rules at the tun inbound's priorities, which sing-tun shares"),
    ("auto-nft", "The former name of `ours clean`", "ours auto-nft clean [-c config.yaml]"),
    ("version", "Print the version", "ours version [-n]   (also ours --version, ours -V)

  -n, --name   print the version number alone"),
];

pub fn usage() -> String {
    let mut text = String::from("usage: ours <command> [flags]\n\ncommands:\n");
    for (name, summary, _) in COMMANDS {
        text.push_str(&format!("  {name:<10} {summary}\n"));
    }
    text.push_str("\n`ours help <command>` or `ours <command> --help` describes a command.");
    text
}

pub fn command_usage(command: &str) -> Result<String, String> {
    COMMANDS
        .iter()
        .find(|(name, _, _)| *name == command)
        .map(|(_, summary, usage)| format!("{summary}.\n\nusage: {usage}"))
        .ok_or_else(|| format!("unknown command: {command}\n{}", usage()))
}

/// Help, `version` and the commands that need no configuration; `None` for the others.
pub fn early(args: &[String]) -> Option<Result<(), String>> {
    let first = args.first().map(String::as_str);
    let help = |text: String| {
        println!("{text}");
        Ok(())
    };
    Some(match first {
        None => Err(usage()),
        Some("-h" | "--help") => help(usage()),
        Some("help") => match args.get(1) {
            None => help(usage()),
            Some(command) => command_usage(command).and_then(help),
        },
        Some("client") if args[1..].iter().any(|arg| arg == "-h" || arg == "--help") => {
            help(format!("usage:\n{}", crate::clients::USAGE))
        }
        Some(command) if args[1..].iter().any(|arg| arg == "-h" || arg == "--help") => {
            command_usage(command).and_then(help)
        }
        Some("version" | "--version" | "-V") => version(&args[1..]),
        Some("generate") => crate::generate::run(&args[1..]),
        Some("rule-set") => crate::rule_set::run(&args[1..]),
        _ => return None,
    })
}

/// What the log starts with: the version and the build it is.
pub fn build() -> String {
    format!(
        "ours {} ({}, {}, {})",
        env!("CARGO_PKG_VERSION"),
        env!("OURS_COMMIT"),
        env!("OURS_BUILD_DATE"),
        env!("OURS_TARGET")
    )
}

fn version(args: &[String]) -> Result<(), String> {
    let flags = Flags::parse(args, &[], &[("-n", "--name")])?;
    flags.positional(0, "version")?;
    let version = env!("CARGO_PKG_VERSION");
    if flags.has("--name") {
        println!("{version}");
        return Ok(());
    }
    println!("ours version {version}\n");
    println!("Commit: {}", env!("OURS_COMMIT"));
    println!("Build date: {}", env!("OURS_BUILD_DATE"));
    println!("Target: {} ({})", env!("OURS_TARGET"), env!("OURS_PROFILE"));
    println!(
        "Environment: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("Features: {}", crate::modules::ENABLED.join(","));
    Ok(())
}

/// The flags of a command and its other arguments. Each flag is known by its long name.
pub struct Flags {
    pub positional: Vec<String>,
    values: HashMap<&'static str, Vec<String>>,
}

impl Flags {
    /// `valued` and `switches` are pairs of a short and a long name; the short may be empty.
    pub fn parse(
        args: &[String],
        valued: &[(&'static str, &'static str)],
        switches: &[(&'static str, &'static str)],
    ) -> Result<Flags, String> {
        let mut flags = Flags {
            positional: Vec::new(),
            values: HashMap::new(),
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                flags.positional.extend(args.cloned());
                break;
            }
            if !arg.starts_with('-') || arg == "-" {
                flags.positional.push(arg.clone());
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
                _ => (arg.as_str(), None),
            };
            let known = |list: &[(&'static str, &'static str)]| {
                list.iter()
                    .find(|(short, long)| (!short.is_empty() && *short == name) || *long == name)
                    .map(|(_, long)| *long)
            };
            if let Some(long) = known(valued) {
                let value = inline
                    .or_else(|| args.next().cloned())
                    .ok_or_else(|| format!("missing value for {name}"))?;
                flags.values.entry(long).or_default().push(value);
            } else if let Some(long) = known(switches) {
                if inline.is_some() {
                    return Err(format!("{name} takes no value"));
                }
                flags.values.entry(long).or_default();
            } else {
                return Err(format!("unknown flag: {arg}"));
            }
        }
        Ok(flags)
    }

    pub fn has(&self, long: &str) -> bool {
        self.values.contains_key(long)
    }

    /// The flag's last value.
    pub fn value(&self, long: &str) -> Option<&str> {
        self.values
            .get(long)
            .and_then(|values| values.last())
            .map(String::as_str)
    }

    pub fn values(&self, long: &str) -> &[String] {
        self.values.get(long).map(Vec::as_slice).unwrap_or_default()
    }

    /// Refuses other than `count` arguments besides the flags.
    pub fn positional(&self, count: usize, command: &str) -> Result<&[String], String> {
        if self.positional.len() != count {
            return Err(format!(
                "{command} takes {count} argument{}, not {}\n{}",
                if count == 1 { "" } else { "s" },
                self.positional.len(),
                command_usage(command.split(' ').next().unwrap_or(command))?
            ));
        }
        Ok(&self.positional)
    }
}
