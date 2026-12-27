#[cfg(feature = "auto-nft")]
mod auto_nft;
#[cfg(not(feature = "auto-nft"))]
#[path = "auto_nft_disabled.rs"]
mod auto_nft;
mod cli;
#[cfg(feature = "clients")]
mod clients;
#[cfg(not(feature = "clients"))]
#[path = "clients_disabled.rs"]
mod clients;
mod diff;
mod explain;
mod format;
mod generate;
mod leftovers;
mod log;
mod modules;
mod permissions;
mod redact;
mod rule_set;
mod subscriptions;
#[cfg(feature = "tools")]
mod tools;

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use ours_api::config::Config;
use ours_kernel::{Instance, Runtime};
use tracing::info;

struct Args {
    command: String,
    positional: Vec<String>,
    configs: Vec<String>,
    directories: Vec<String>,
    working_dir: Option<String>,
    /// The connection `explain` describes, by flag name.
    connection: std::collections::HashMap<String, String>,
    /// The configuration `check --diff` compares the loaded one with.
    diff: Option<String>,
    /// `check --view`: print what the dashboard shows of the configuration.
    view: bool,
    /// `check --view --secrets`: keep the secrets in what it prints.
    secrets: bool,
    /// `check --fetch`: download the subscriptions.
    fetch: bool,
    /// Whether `run` reloads when the configuration files change.
    watch: bool,
    /// `format -w`: write the result back.
    write: bool,
    dashboard: Option<String>,
    /// `--cpus`, `--cpu-affinity` and `--shards`: what they set of the `runtime` section.
    runtime: Vec<(String, String)>,
}

/// The flags each command reading a configuration takes, besides `-c`, `-C` and `-D`: valued,
/// then switches, each a short and a long name.
type Table = (
    &'static [(&'static str, &'static str)],
    &'static [(&'static str, &'static str)],
);

fn flags_of(command: &str) -> Table {
    match command {
        "run" => (
            &[
                ("", "--dashboard"),
                ("", "--cpus"),
                ("", "--cpu-affinity"),
                ("", "--shards"),
            ],
            &[("", "--watch")],
        ),
        "check" => (
            &[("", "--diff")],
            &[("", "--view"), ("", "--secrets"), ("", "--fetch")],
        ),
        "explain" => (
            &[
                ("", "--inbound"),
                ("", "--network"),
                ("", "--source"),
                ("", "--destination"),
                ("", "--protocol"),
                ("", "--domain"),
                ("", "--client"),
                ("", "--user"),
                ("", "--resolved"),
                ("", "--dns"),
                ("", "--type"),
            ],
            &[],
        ),
        "format" => (&[], &[("-w", "--write")]),
        "tools" => (&[("-o", "--outbound"), ("-n", "--network")], &[]),
        "client" => (&[("", "--name"), ("", "--format"), ("", "--host")], &[]),
        _ => (&[], &[]),
    }
}

/// The commands that read a configuration, with the arguments each takes besides the flags.
const CONFIGURED: &[&str] = &[
    "run", "check", "explain", "format", "schema", "clean", "auto-nft", "tools", "client",
];

fn parse_args() -> Result<Args, String> {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let command = all.first().cloned().ok_or_else(cli::usage)?;
    if !CONFIGURED.contains(&command.as_str()) {
        return Err(cli::command_usage(&command)
            .err()
            .unwrap_or_else(|| format!("unknown command: {command}")));
    }
    let (valued, switches) = flags_of(&command);
    let mut valued = valued.to_vec();
    if command != "schema" {
        valued.extend([
            ("-c", "--config"),
            ("-C", "--config-directory"),
            ("-D", "--directory"),
        ]);
    }
    let usage = |error: String| {
        format!(
            "{error}\n{}",
            cli::command_usage(&command).unwrap_or_default()
        )
    };
    let flags = cli::Flags::parse(&all[1..], &valued, switches).map_err(usage)?;
    let mut parsed = Args {
        command: command.clone(),
        positional: flags.positional.clone(),
        configs: flags.values("--config").to_vec(),
        directories: flags.values("--config-directory").to_vec(),
        working_dir: flags.value("--directory").map(str::to_string),
        connection: Default::default(),
        diff: flags.value("--diff").map(str::to_string),
        view: flags.has("--view"),
        secrets: flags.has("--secrets"),
        fetch: flags.has("--fetch"),
        watch: flags.has("--watch"),
        write: flags.has("--write"),
        dashboard: flags.value("--dashboard").map(str::to_string),
        runtime: Vec::new(),
    };
    for (flag, key) in [
        ("--cpus", "cpus"),
        ("--cpu-affinity", "cpu_affinity"),
        ("--shards", "shards"),
    ] {
        if let Some(value) = flags.value(flag) {
            parsed.runtime.push((key.to_string(), value.to_string()));
        }
    }
    for (_, long) in valued.iter().filter(|(_, long)| {
        ![
            "--config",
            "--config-directory",
            "--directory",
            "--diff",
            "--dashboard",
            "--cpus",
            "--cpu-affinity",
            "--shards",
        ]
        .contains(long)
    }) {
        if let Some(value) = flags.value(long) {
            parsed
                .connection
                .insert(long.trim_start_matches('-').to_string(), value.to_string());
        }
    }
    if let Some(dashboard) = &parsed.dashboard
        && !dashboard
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|address| address.ip().is_loopback())
    {
        return Err(format!(
            "--dashboard: `{dashboard}` is not a loopback address and port; for example --dashboard 127.0.0.1:9090"
        ));
    }
    // The configuration, written the way most commands take a file.
    if ["run", "check", "explain", "format", "clean"].contains(&command.as_str()) {
        match parsed.positional.as_slice() {
            [] => {}
            [path] if parsed.configs.is_empty() && parsed.directories.is_empty() => {
                parsed.configs.push(path.clone())
            }
            [path] => {
                return Err(usage(format!(
                    "`{path}`: the configuration is given once, with `-c` or `-C`"
                )));
            }
            [_, extra, ..] => {
                return Err(usage(format!(
                    "`{extra}`: {command} takes one configuration"
                )));
            }
        }
        parsed.positional.clear();
    }
    if parsed.secrets && !parsed.view {
        return Err(usage("--secrets goes with --view".to_string()));
    }
    let stdin = |path: &str| path == "-" || path == "stdin";
    if parsed.diff.as_deref().is_some_and(stdin) && parsed.configs.iter().any(|path| stdin(path)) {
        return Err(usage(
            "stdin is read once: give one of the two as a file".to_string(),
        ));
    }
    let shown = [
        ("--view", parsed.view),
        ("--diff", parsed.diff.is_some()),
        ("--fetch", parsed.fetch),
    ];
    if let [(first, _), (second, _), ..] =
        shown.iter().filter(|(_, given)| *given).collect::<Vec<_>>()[..]
    {
        return Err(usage(format!(
            "{first} and {second} show different things: give one"
        )));
    }
    if parsed.configs.len() + parsed.directories.len() > 1 {
        return Err(usage(
            "one configuration: give `-c` or `-C` once".to_string(),
        ));
    }
    if parsed.configs.is_empty() && parsed.directories.is_empty() {
        parsed.configs.push("config.yaml".to_string());
    }
    Ok(parsed)
}

struct Loaded {
    path: String,
    source: Vec<u8>,
    config: Config,
    subscriptions: Vec<ours_mod_subscriptions::config::Subscription>,
    /// What loaded but may not be what was meant.
    warnings: Vec<String>,
    origins: Vec<ours_native_config::Origin>,
}

impl Loaded {
    /// A build error of this configuration with the place in the file of what it names.
    fn placed(&self, error: String) -> String {
        let source = String::from_utf8_lossy(&self.source);
        match ours_native_config::place(&source, &self.origins, &error) {
            Some(placed) => format!("{}: {}", self.path, told(&placed, source.as_bytes())),
            None => error,
        }
    }
}

/// An error with its place, and the line of the file on a terminal only: the line may hold a
/// password, and what a service, a container or CI prints is kept and read by others.
fn told(error: &ours_yaml::Error, source: &[u8]) -> String {
    if std::io::stderr().is_terminal() {
        error.rendered(source)
    } else {
        error.located(source)
    }
}

fn read_config_at(path: String) -> Result<Loaded, String> {
    if std::fs::metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(format!(
            "{path} is a directory: a directory of configuration files is given with `-C`"
        ));
    }
    // A configuration is text a person writes: past this it is a device or the wrong file.
    const LARGEST: u64 = 64 << 20;
    let mut source = Vec::new();
    if path == "stdin" || path == "-" {
        std::io::stdin().take(LARGEST + 1).read_to_end(&mut source)
    } else {
        std::fs::File::open(&path).and_then(|file| file.take(LARGEST + 1).read_to_end(&mut source))
    }
    .map_err(|error| format!("read config at {path}: {error}"))?;
    if source.len() as u64 > LARGEST {
        return Err(format!(
            "{path}: larger than {} MiB, not a configuration",
            LARGEST >> 20
        ));
    }
    if let Some(hint) = ours_native_config::foreign_format(&source) {
        return Err(format!("{path}: {hint}"));
    }
    if path != "stdin" && path != "-" && !ours_native_config::is_native_path(Path::new(&path)) {
        return Err(format!(
            "{path}: the configuration is a YAML file (.yaml or .yml)"
        ));
    }
    let text = std::str::from_utf8(&source).map_err(|error| format!("{path}: {error}"))?;
    let loaded =
        subscriptions::load(text).map_err(|error| format!("{path}: {}", told(&error, &source)))?;
    Ok(Loaded {
        path,
        source,
        config: loaded.config,
        subscriptions: loaded.subscriptions,
        warnings: loaded.warnings,
        origins: loaded.origins,
    })
}

/// The `-c` files, then the YAML files of each `-C` directory, sorted by path.
fn read_configs(args: &Args) -> Result<Vec<Loaded>, String> {
    let mut loaded = Vec::new();
    for path in &args.configs {
        loaded.push(read_config_at(path.clone())?);
    }
    for directory in &args.directories {
        let entries = std::fs::read_dir(directory)
            .map_err(|error| format!("read config directory at {directory}: {error}"))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|error| format!("read config directory at {directory}: {error}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if ours_native_config::is_native_path(Path::new(&name))
                && !entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                names.push(name);
            }
        }
        names.sort();
        for name in names {
            loaded.push(read_config_at(
                Path::new(directory)
                    .join(name)
                    .to_string_lossy()
                    .into_owned(),
            )?);
        }
    }
    loaded.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(loaded)
}

/// The configuration the runtime takes: one YAML file.
fn read_config(args: &Args) -> Result<Loaded, String> {
    let mut loaded = read_configs(args)?;
    match loaded.len() {
        1 => Ok(loaded.remove(0)),
        n => Err(format!(
            "the configuration directory holds {n} YAML files; the runtime takes one"
        )),
    }
}

fn run() -> Result<(), String> {
    if let Some(result) = cli::early(&std::env::args().skip(1).collect::<Vec<_>>()) {
        return result;
    }
    let args = parse_args()?;
    if let Some(directory) = &args.working_dir {
        if std::fs::metadata(directory).is_err() {
            let _ = std::fs::create_dir_all(directory);
        }
        std::env::set_current_dir(directory)
            .map_err(|error| format!("chdir {directory}: {error}"))?;
    }
    if args.command == "schema" {
        let text = ours_native_config::json_schema(&modules::get().decoders());
        return match args.positional.as_slice() {
            [] => log::out(text.as_bytes()),
            [output] => {
                std::fs::write(output, text).map_err(|error| format!("write output: {error}"))
            }
            _ => Err(format!(
                "schema takes at most one output path\n{}",
                cli::command_usage("schema")?
            )),
        };
    }
    if args.command == "clean" || args.command == "auto-nft" {
        // `auto-nft clean` is what `clean` was called before it removed the tun inbound's too.
        if args.command == "auto-nft" && args.positional != ["clean"] {
            return Err(format!(
                "auto-nft takes `clean`\n{}",
                cli::command_usage("auto-nft")?
            ));
        }
        // Without a readable configuration the defaults name what to remove.
        let options = read_config(&args).ok().map(|loaded| loaded.config);
        return leftovers::command(options.as_ref());
    }
    if args.command == "client"
        && matches!(
            args.positional.first().map(String::as_str),
            None | Some("help")
        )
    {
        println!("usage:\n{}", clients::USAGE);
        return Ok(());
    }
    if args.command == "tools" {
        return tools(&args);
    }
    if args.command == "format" {
        return format::run(&read_configs(&args)?, args.write);
    }
    let loaded = read_config(&args)?;
    match args.command.as_str() {
        "client" => {
            let config = loaded.config.clone();
            let source = String::from_utf8_lossy(&loaded.source).into_owned();
            // A change to the YAML goes back to the one file it was read from.
            let path = saved_file(&args);
            clients::run(
                &args.positional[0],
                &args.positional[1..],
                &args.connection,
                &config,
                &source,
                path.as_deref(),
            )
        }
        "run" => run_instance(&args, &loaded.config, &loaded),
        "check" => match &args.diff {
            // `-c` names the configuration that runs, `--diff` the one to compare it with.
            Some(other) => {
                let next = read_config_at(other.clone())?.config;
                let running = loaded.config;
                // The configurations differ, which is not an error: the plan is the answer.
                diff::print(&running, &next);
                Ok(())
            }
            None if args.view => {
                // The runtime's options as the dashboard draws them, and where each is written.
                let options = loaded.config.clone();
                let source = String::from_utf8_lossy(&loaded.source);
                let mut objects = ours_native_config::objects(&source, &modules::get().decoders())
                    .map_err(|error| error.located(source.as_bytes()))?;
                let mut config = ours_native_config::runtime(&options);
                // An issue asks for the configuration; what is printed can go there as it is.
                if !args.secrets {
                    redact::json(&mut config);
                    redact::objects(&mut objects);
                }
                let view = ours_json::Value::Object(vec![
                    ours_json::Member::new("config", config),
                    ours_json::Member::new("objects", objects),
                ]);
                log::out(ours_json::to_string_pretty(&view).as_bytes())
            }
            None if args.fetch => {
                let options = loaded.config.clone();
                subscriptions::check_fetch(&loaded.subscriptions, &options)
            }
            None => {
                let options = loaded.config.clone();
                for warning in &loaded.warnings {
                    eprintln!("WARN {warning}");
                }
                auto_nft::check(&options)?;
                let log = options.sections.get("log").cloned().unwrap_or_default();
                log::check(&log).map_err(|error| loaded.placed(error))?;
                let layout = layout(&args, &options)?;
                for warning in layout.warnings() {
                    eprintln!("WARN {warning}");
                }
                // What `config_file` skipped is otherwise only logged when the endpoint is built.
                #[cfg(feature = "wireguard")]
                for (tag, blocks) in &options.endpoints {
                    if let Ok(endpoint) =
                        blocks.protocol::<ours_mod_wireguard::options::WireGuardEndpointOptions>()
                    {
                        endpoint.warnings.iter().for_each(|warning| {
                            eprintln!("WARN endpoint/wireguard[{tag}]: {warning}")
                        });
                    }
                }
                log::init_check();
                Instance::check(&options, modules::get()).map_err(|error| loaded.placed(error))?;
                permissions::warn(&options);
                Ok(())
            }
        },
        "explain" => explain::run(&loaded.config, &args.connection),
        other => Err(format!("unknown command: {other}\n{}", cli::usage())),
    }
}

/// `tools`: through the configuration's outbounds, or directly when the default `config.yaml`
/// is not there.
#[cfg(feature = "tools")]
fn tools(args: &Args) -> Result<(), String> {
    let implied = args.directories.is_empty()
        && args.configs == ["config.yaml"]
        && !Path::new("config.yaml").exists();
    let config = if implied {
        tools::direct()?
    } else {
        read_config(args)?.config
    };
    tools::run(&config, &args.positional, &args.connection)
}

#[cfg(not(feature = "tools"))]
fn tools(_: &Args) -> Result<(), String> {
    Err("tools are not built in (feature `tools`)".to_string())
}

/// The mark of the process's own sockets that a tun inbound's `auto_redirect` lets by.
fn tun_own_mark(options: &ours_api::config::Config) -> u32 {
    #[cfg(feature = "tun")]
    return ours_mod_tun::own_mark(options);
    #[cfg(not(feature = "tun"))]
    {
        let _ = options;
        0
    }
}

fn run_instance(args: &Args, options: &Config, loaded: &Loaded) -> Result<(), String> {
    let mut listening = admin_listen(args, options);
    if listening.is_some() {
        log::enable_events();
        ours_metrics::enable(env!("CARGO_PKG_VERSION"), env!("OURS_COMMIT"));
    }
    let logger =
        log::init(log::prepare(options.sections.get("log")).map_err(|error| loaded.placed(error))?);
    info!("{} starting", cli::build());
    let started = Instant::now();
    let layout = layout(args, options)?;
    ours_net_sys::disable_huge_pages();
    if let Some((before, after)) = ours_net_sys::raise_descriptor_limit()
        && before != after
    {
        info!("open files limit raised from {before} to {after}");
    }
    // Each shard opens a reactor and duplicates listeners; size the table before they start.
    ours_net_sys::reserve_descriptors(256 + 16 * layout.shards);
    let runtime = Runtime::start(&layout).map_err(|error| format!("start runtime: {error}"))?;
    let _presence = leftovers::at_start(options);
    let mut instance =
        Instance::new(options, modules::get()).map_err(|error| loaded.placed(error))?;
    auto_nft::prepare(options, &instance)?;
    subscriptions::attach(&instance);
    let capture = auto_nft::AutoNft::new();
    // Signals are watched from the main thread, which otherwise only waits.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("start runtime: {error}"))?
        .block_on(async {
            use tokio::signal::unix::{SignalKind, signal};
            let watch = |kind| signal(kind).map_err(|error| format!("watch signals: {error}"));
            let mut interrupt = watch(SignalKind::interrupt())?;
            let mut terminate = watch(SignalKind::terminate())?;
            let mut hangup = watch(SignalKind::hangup())?;
            let mut reopen_log = watch(SignalKind::user_defined1())?;
            let started_up = stoppable(instance.start(&runtime), &mut interrupt, &mut terminate).await;
            // Whatever ends the run, the capture is undone: left in place it sends the traffic of
            // the host and its LAN to sockets that are gone.
            let served = ours_api::panic::caught(async {
                match started_up {
                    Ok(started) => started?,
                    Err(None) => return Ok(()),
                    Err(Some(panicked)) => return Err(panicked),
                }
                capture.sync(options, &instance).map_err(|error| format!("auto_nft: {error}"))?;
                let rule_sets_changed = std::sync::Arc::clone(instance.dispatcher().rule_sets_changed());
                // A test asks for a panic outside any connection, to see that it stops the process.
                #[cfg(debug_assertions)]
                if std::env::var("OURS_TEST_PANIC").is_ok_and(|place| place == "core") {
                    ours_api::task::spawn(async { panic!("OURS_TEST_PANIC") });
                }
                for warning in loaded.warnings.iter().cloned().chain(layout.warnings()) {
                    tracing::warn!("{warning}");
                }
                let mut running = ui::Running { options: options.clone(), source: String::from_utf8_lossy(&loaded.source).into_owned() };
                // The subscriptions' module follows them with each configuration; what it says here is
                // that their servers changed.
                let mut subscription_changes = subscriptions::changes(&instance);
                let mut changed = changes(args)?;
                // Before its address is told: it shows every connection made from then on.
                let mut dashboard = if listening.is_some() { Some(ui::State::new(&running, saved_file(args), &instance)?) } else { None };
                let mut admin_requests = match &listening { Some(addr) => Some(ui::listen(addr, &admin_of(options).users).await?), None => None };
                info!("ours started ({:.2}s, {} threads)", started.elapsed().as_secs_f64(), runtime.shards().len());
                notify_ready();
                loop {
                    tokio::select! {
                        _ = interrupt.recv() => { info!("ours stopping (SIGINT)"); break }
                        _ = terminate.recv() => { info!("ours stopping (SIGTERM)"); break }
                        _ = ours_api::panic::stopped() => return Err("stopped after a panic".to_string()),
                        _ = reopen_log.recv() => {
                            if let Err(error) = logger.reopen() {
                                tracing::error!("reopen log: {error}");
                            }
                        },
                        _ = hangup.recv() => {
                            match stoppable(reload(args, &mut instance, &runtime, &logger, &capture, &mut running, &mut dashboard), &mut interrupt, &mut terminate).await {
                                Ok(true) => admin_reloaded(args, &mut admin_requests, &mut listening, &running.options).await,
                                Ok(false) => {}
                                Err(None) => break,
                                Err(Some(panicked)) => return Err(panicked),
                            }
                        },
                        // Never resolves without `--watch`. A file the dashboard saved already runs:
                        // reading it again would only move the revision.
                        Some(()) = received(&mut changed) => {
                            if dashboard.as_mut().is_some_and(|state| state.on_disk(&running)) {
                                continue;
                            }
                            match stoppable(reload(args, &mut instance, &runtime, &logger, &capture, &mut running, &mut dashboard), &mut interrupt, &mut terminate).await {
                                Ok(true) => admin_reloaded(args, &mut admin_requests, &mut listening, &running.options).await,
                                Ok(false) => {}
                                Err(None) => break,
                                Err(Some(panicked)) => return Err(panicked),
                            }
                        },
                        Some(()) = subscription_changes.recv() => {
                            if let Some(state) = &dashboard {
                                state.count_peers(&running, &instance);
                            }
                            let reloaded = match stoppable(reload_subscriptions(args, &mut instance, &runtime, &logger, &capture, &running.source), &mut interrupt, &mut terminate).await { Ok(reloaded) => reloaded, Err(None) => break, Err(Some(panicked)) => return Err(panicked) };
                            if let Some(options) = reloaded {
                                running.options = options;
                                if let Some(state) = &mut dashboard {
                                    state.refresh();
                                    state.count_peers(&running, &instance);
                                }
                            }
                        },
                        () = trial_over(&dashboard) => {
                            if let Some(state) = &mut dashboard {
                                let host = Admin { args, logger: &logger, auto_nft: &capture, runtime: &runtime, listening: listening.as_deref() };
                                match stoppable(state.end_trial(&mut running, &mut instance, &host), &mut interrupt, &mut terminate).await {
                                    Ok(true) => admin_reloaded(args, &mut admin_requests, &mut listening, &running.options).await,
                                    Ok(false) => {}
                                    Err(None) => break,
                                    Err(Some(panicked)) => return Err(panicked),
                                }
                            }
                        },
                        _ = rule_sets_changed.notified() => {
                            if let Err(error) = capture.resync(&instance) {
                                tracing::error!("auto_nft: {error}");
                            }
                        },
                        Some(request) = next_admin(&mut admin_requests) => {
                            if let Some(state) = &mut dashboard {
                                let served = stoppable(state.serve(request, &mut running, &mut instance, &Admin { args, logger: &logger, auto_nft: &capture, runtime: &runtime, listening: listening.as_deref() }), &mut interrupt, &mut terminate).await;
                                // The dashboard may have applied another configuration.
                                match served {
                                    Ok(true) => admin_reloaded(args, &mut admin_requests, &mut listening, &running.options).await,
                                    Ok(false) => {}
                                    Err(None) => break,
                                    Err(Some(panicked)) => return Err(panicked),
                                }
                            }
                        },
                    }
                }
                if let Some(state) = &dashboard {
                    state.save_history();
                }
                Ok::<(), String>(())
            })
            .await
            .unwrap_or_else(|| Err("stopped after a panic".to_string()));
            // Traffic goes back to the kernel before the inbound it was sent to closes.
            if let Err(error) = capture.close() {
                tracing::error!("auto_nft: {error}");
            }
            let deadline = tokio::time::sleep(std::time::Duration::from_secs(10));
            let forced = tokio::select! {
                () = instance.close(&runtime) => None,
                () = deadline => Some("shutdown timed out after 10 seconds"),
                _ = interrupt.recv() => Some("shutdown interrupted by SIGINT"),
                _ = terminate.recv() => Some("shutdown interrupted by SIGTERM"),
            };
            if let Some(reason) = forced {
                // Dropping Runtime joins its threads, which may be the reason close stalled.
                log::flush(log::FLUSH);
                eprintln!("FATAL {reason}");
                #[expect(clippy::exit, reason = "returning drops the runtime, which joins the threads that stalled")]
                std::process::exit(1);
            }
            info!("ours stopped");
            served
        })
}

/// Runs `step` (a start, a reload) unless the process is asked to stop first: `Err(None)` for a
/// signal, `Err(Some(_))` for a panic. Neither waits for a rule-set download or a slow close.
async fn stoppable<T>(
    step: impl std::future::Future<Output = T>,
    interrupt: &mut tokio::signal::unix::Signal,
    terminate: &mut tokio::signal::unix::Signal,
) -> Result<T, Option<String>> {
    tokio::select! {
        done = step => Ok(done),
        _ = interrupt.recv() => { info!("ours stopping (SIGINT)"); Err(None) }
        _ = terminate.recv() => { info!("ours stopping (SIGTERM)"); Err(None) }
        () = ours_api::panic::stopped() => Err(Some("stopped after a panic".to_string())),
    }
}

/// Reports readiness to the supervisor, if it supplied a notification socket.
fn notify_ready() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let result = (|| -> std::io::Result<()> {
        let address = match path.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(path)?,
        };
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        socket.send_to_addr(b"READY=1", &address)?;
        Ok(())
    })();
    if let Err(error) = result {
        tracing::warn!("notify readiness: {error}");
    }
}

/// Where the shards run: the `runtime` section with the command line's overrides, against the
/// CPUs the process may run on.
fn layout(args: &Args, options: &Config) -> Result<ours_kernel::Layout, String> {
    use ours_config::options::{CpuAffinity, Cpus, RuntimeOptions};
    let mut runtime = options
        .sections
        .get::<RuntimeOptions>("runtime")
        .cloned()
        .unwrap_or_default();
    for (key, value) in &args.runtime {
        match key.as_str() {
            "cpus" if value == "auto" => runtime.cpus = Cpus::Auto,
            "cpus" => {
                let cpus = value
                    .split(',')
                    .map(|cpu| {
                        cpu.trim()
                            .parse::<usize>()
                            .map_err(|_| format!("--cpus: not a CPU number: {cpu}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                runtime.cpus = Cpus::List(cpus);
            }
            "cpu_affinity" => {
                runtime.cpu_affinity = match value.as_str() {
                    "pin" => CpuAffinity::Pin,
                    "none" => CpuAffinity::None,
                    _ => {
                        return Err(format!(
                            "--cpu-affinity: expected `pin` or `none`, not {value}"
                        ));
                    }
                }
            }
            _ => {
                runtime.shards = value
                    .parse()
                    .map_err(|_| format!("--shards: not a number: {value}"))?
            }
        }
    }
    let allowed =
        ours_net_sys::allowed_cpus().map_err(|error| format!("read CPU affinity: {error}"))?;
    // std reads the cgroup's cpu.max as well as the affinity mask, and rounds the quota down: one
    // more shard uses up a quota such as 1.5 CPUs.
    let parallelism =
        std::thread::available_parallelism().map_or(usize::MAX, |cpus| cpus.get() + 1);
    ours_kernel::Layout::of(&runtime, &allowed, parallelism)
}

/// Waits for a change to the files, if they are watched at all.
async fn received(changes: &mut Option<tokio::sync::mpsc::Receiver<()>>) -> Option<()> {
    match changes {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

/// Signals when the configuration the arguments name changes on disk, if `--watch` asked for it;
/// without it the receiver is `None`, and the loop's branch never fires. A reload that fails
/// leaves the files as they are, so the next change is the one that tries again.
fn changes(args: &Args) -> Result<Option<tokio::sync::mpsc::Receiver<()>>, String> {
    if !args.watch {
        return Ok(None);
    }
    // `run` already moved to `-D` and read the files from there, so relative paths resolve now.
    let paths = args.configs.iter().map(|path| {
        std::path::absolute(path).map_err(|error| format!("read config path {path}: {error}"))
    });
    let directories = args.directories.iter().map(|path| {
        std::path::absolute(path).map_err(|error| format!("read config directory {path}: {error}"))
    });
    let files = paths.collect::<Result<Vec<_>, _>>()?;
    let directories = directories.collect::<Result<Vec<_>, _>>()?;
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    // One task per path, each reporting only that something changed: the reload reads them all.
    let files = files
        .into_iter()
        .map(|path| (ours_net_sys::watch::Watcher::new(&path), path));
    let directories = directories.into_iter().map(|path| {
        let watcher = ours_net_sys::watch::Watcher::directory_matching(&path, |name| {
            ours_native_config::is_native_path(Path::new(name))
        });
        (watcher, path)
    });
    for (watcher, path) in files.chain(directories) {
        let mut watcher = watcher.map_err(|error| format!("watch {}: {error}", path.display()))?;
        let sender = sender.clone();
        ours_api::task::spawn(async move {
            while watcher.changed().await.is_ok() {
                if sender.send(()).await.is_err() {
                    return;
                }
            }
        });
    }
    Ok(Some(receiver))
}

/// Switches the instance to `next` with what follows the configuration outside it: the log,
/// the shards and auto_nft. Every reload goes through here; on an error what ran keeps running.
async fn apply(
    args: &Args,
    instance: &mut Instance,
    runtime: &Runtime,
    logger: &log::Logger,
    capture: &auto_nft::AutoNft,
    next: &Config,
) -> Result<ours_kernel::Reloaded, String> {
    let log = log::prepare(next.sections.get("log"))?;
    let layout = layout(args, next)?;
    let reloaded = instance.reload(next, modules::get(), runtime).await?;
    logger.apply(log);
    for warning in runtime.apply(&layout) {
        tracing::warn!("{warning}");
    }
    if let Err(error) = capture.sync(next, instance) {
        tracing::error!("auto_nft: {error}");
    }
    Ok(reloaded)
}

/// Applies the configuration as it is now on disk and makes it `running`; on any error the
/// running one stays. True when it switched.
async fn reload(
    args: &Args,
    instance: &mut Instance,
    runtime: &Runtime,
    logger: &log::Logger,
    capture: &auto_nft::AutoNft,
    running: &mut ui::Running,
    dashboard: &mut Option<ui::State>,
) -> bool {
    let started = Instant::now();
    if let Some(state) = dashboard {
        state.count_peers(running, instance);
    }
    let result = async {
        let loaded = read_config(args)?;
        let options = loaded.config.clone();
        let reloaded = apply(args, instance, runtime, logger, capture, &options)
            .await
            .map_err(|error| loaded.placed(error))?;
        let source = String::from_utf8_lossy(&loaded.source).into_owned();
        Ok::<_, String>((reloaded, ui::Running { options, source }))
    }
    .await;
    match result {
        Ok((reloaded, next)) => {
            info!(
                "reloaded ({:.2}s): {} components changed{}, {} connections closed, {} kept",
                started.elapsed().as_secs_f64(),
                reloaded.plan.changes.len(),
                changed(&reloaded.plan),
                reloaded.closed,
                reloaded.kept
            );
            let previous = std::mem::replace(running, next);
            if let Some(state) = dashboard {
                state.reloaded(previous, running);
                state.count_peers(running, instance);
            }
            true
        }
        Err(error) => {
            // The line of the file that follows may hold a password, and the journal has more readers.
            let error = error.lines().next().unwrap_or_default();
            tracing::error!("reload: {error}");
            if let Some(state) = dashboard {
                state.reload_failed(
                    args.configs
                        .iter()
                        .chain(&args.directories)
                        .next()
                        .map_or("", String::as_str),
                    error,
                );
            }
            false
        }
    }
}

/// ` (inbound[in] updated, …)`: what a reload changed, the first few of it.
fn changed(plan: &ours_api::plan::Plan) -> String {
    use ours_api::plan::Change;
    const SHOWN: usize = 8;
    let mut named: Vec<String> = plan
        .changes
        .iter()
        .take(SHOWN)
        .map(|(id, change)| {
            let how = match change {
                Change::Added => "added",
                Change::Removed => "removed",
                Change::Updated => "updated",
                Change::DependencyChanged(_) => "rebuilt",
            };
            format!("{id} {how}")
        })
        .collect();
    if plan.changes.len() > SHOWN {
        named.push(format!("{} more", plan.changes.len() - SHOWN));
    }
    match named.is_empty() {
        true => String::new(),
        false => format!(" ({})", named.join(", ")),
    }
}

/// Applies the configuration that runs with the servers its subscriptions hold now.
async fn reload_subscriptions(
    args: &Args,
    instance: &mut Instance,
    runtime: &Runtime,
    logger: &log::Logger,
    capture: &auto_nft::AutoNft,
    source: &str,
) -> Option<Config> {
    let started = Instant::now();
    let result = subscriptions::reload(source, async |loaded| {
        apply(args, instance, runtime, logger, capture, &loaded.config).await
    })
    .await;
    match result {
        Ok((reloaded, loaded)) => {
            for warning in &loaded.warnings {
                tracing::warn!("{warning}");
            }
            info!(
                "subscriptions changed, reloaded ({:.2}s): {} components changed{}, {} connections closed, {} kept",
                started.elapsed().as_secs_f64(),
                reloaded.plan.changes.len(),
                changed(&reloaded.plan),
                reloaded.closed,
                reloaded.kept
            );
            Some(loaded.config)
        }
        Err(error) => {
            tracing::error!("reload for subscriptions: {error}");
            None
        }
    }
}

fn admin_of(options: &Config) -> ui::options::AdminOptions {
    options
        .sections
        .get::<ui::options::AdminOptions>("admin")
        .cloned()
        .unwrap_or_default()
}

/// Where the Admin API listens: `--dashboard`, otherwise `admin.listen`.
fn admin_listen(args: &Args, options: &Config) -> Option<String> {
    args.dashboard
        .clone()
        .or_else(|| Some(admin_of(options).listen).filter(|listen| !listen.is_empty()))
}

/// Applies the `admin` section of the configuration that now runs: its users at once, and a new
/// address by listening there instead. Turning the API on or off takes a restart: what it
/// records is only recorded from the start.
async fn admin_reloaded(
    args: &Args,
    requests: &mut Option<ui::Requests>,
    listening: &mut Option<String>,
    options: &Config,
) {
    let users = admin_of(options).users;
    let wanted = admin_listen(args, options);
    match (listening.as_deref(), wanted.as_deref()) {
        (Some(now), Some(next)) if now != next => {
            if let Some(current) = requests {
                match current.moved(next, &users).await {
                    Ok(moved) => {
                        info!("admin: listening on {next} instead of {now}");
                        *current = moved;
                        *listening = wanted;
                    }
                    Err(error) => tracing::error!("admin: {error}; the Admin API stays on {now}"),
                }
            }
        }
        (None, Some(next)) => {
            tracing::warn!("admin: the Admin API starts on {next} after a restart")
        }
        (Some(now), None) => tracing::warn!("admin: the Admin API stays on {now} until a restart"),
        _ => {}
    }
    if let Some(requests) = requests {
        requests.configure(&users);
    }
}

/// Resolves once the time to confirm an applied configuration is over, if one waits for it.
async fn trial_over(dashboard: &Option<ui::State>) {
    match dashboard.as_ref().and_then(ui::State::trial_ends) {
        Some(until) => tokio::time::sleep_until(until).await,
        None => std::future::pending().await,
    }
}

async fn next_admin(requests: &mut Option<ui::Requests>) -> Option<ui::Request> {
    match requests {
        Some(requests) => requests.next().await,
        None => std::future::pending().await,
    }
}

/// The file the dashboard may save the active configuration to: only a single named file,
/// never a merge of several or stdin.
fn saved_file(args: &Args) -> Option<PathBuf> {
    (args.directories.is_empty()
        && args.configs.len() == 1
        && args.configs[0] != "stdin"
        && args.configs[0] != "-")
        .then(|| PathBuf::from(&args.configs[0]))
}

/// What the Admin API borrows from this binary: its protocols, explain, logging,
/// subscriptions and auto_nft.
struct Admin<'a> {
    args: &'a Args,
    logger: &'a log::Logger,
    auto_nft: &'a auto_nft::AutoNft,
    runtime: &'a Runtime,
    listening: Option<&'a str>,
}

impl ui::Host for Admin<'_> {
    fn modules(&self) -> &ours_kernel::Modules {
        modules::get()
    }
    fn version(&self) -> String {
        cli::build()
    }
    fn explain(
        &self,
        options: &Config,
        flags: &std::collections::HashMap<String, String>,
    ) -> Result<ours_api::Metadata, String> {
        explain::connection(options, flags)
    }
    fn explain_dns(
        &self,
        instance: &Instance,
        options: &Config,
        flags: &std::collections::HashMap<String, String>,
    ) -> Result<ui::Explained, String> {
        explain::dns(instance, options, flags)
    }
    fn listening(&self) -> String {
        self.listening.unwrap_or_default().to_string()
    }
    fn listen(&self, options: &Config) -> String {
        admin_listen(self.args, options).unwrap_or_default()
    }
    fn events(&self) -> Vec<ui::Event> {
        log::events()
    }
    fn load(&self, source: &str) -> Result<Config, String> {
        let loaded =
            subscriptions::load(source).map_err(|error| error.located(source.as_bytes()))?;
        let options = loaded.config;
        // What applying it would refuse besides what the instance is built from.
        log::check(&options.sections.get("log").cloned().unwrap_or_default())
            .and_then(|()| auto_nft::check(&options))
            .and_then(|()| layout(self.args, &options).map(drop))
            .map_err(
                |error| match ours_native_config::place(source, &loaded.origins, &error) {
                    Some(placed) => placed.located(source.as_bytes()),
                    None => error,
                },
            )?;
        Ok(options)
    }
    fn subscriptions(&self) -> ours_json::Value {
        subscriptions::status()
    }
    fn update_subscriptions(&self, name: Option<&str>) -> Result<Vec<String>, String> {
        subscriptions::update(name)
    }
    fn clients(
        &self,
        action: &str,
        body: &ours_json::Value,
        options: &Config,
        source: &str,
    ) -> Result<ui::Clients, String> {
        clients::api(action, body, options, source)
    }
    fn apply<'a>(
        &'a self,
        next: &'a Config,
        instance: &'a mut Instance,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<ours_kernel::Reloaded, String>> + 'a>> {
        Box::pin(apply(
            self.args,
            instance,
            self.runtime,
            self.logger,
            self.auto_nft,
            next,
        ))
    }
}

fn main() -> ExitCode {
    log::hook_panics();
    ours_api::memory::set_purge(ours_alloc::purge);
    // What `println!` left buffered fails here, not unseen at exit.
    let ran = run().and_then(|()| log::out(b""));
    log::flush(log::FLUSH);
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        // Run without a command: the usage is the answer, not a failure of something.
        Err(message) if message.starts_with("usage: ") => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        Err(message) => {
            eprintln!("FATAL {message}");
            ExitCode::FAILURE
        }
    }
}
