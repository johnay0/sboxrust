//! `sbox`: sboxrust without the GUI. Shares the data directory with the GUI.

use std::io::Read;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use clap::{CommandFactory, Parser, Subcommand};
use sbox_core::{
    config, download, latency, link, model::Store, paths, session, settings::Settings, sub,
};

#[derive(Parser)]
#[command(
    name = "sbox",
    version,
    about = "sboxrust command line (sing-box wrapper)"
)]
struct Cli {
    /// Data directory (default: the GUI's)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Proxy for downloads (subscriptions, the core, rule sets, updates), e.g. socks5h://127.0.0.1:2080
    #[arg(long, global = true, value_name = "URL")]
    proxy: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the sing-box outbounds for links/subscription text (argument, file or `-` for stdin)
    Parse { input: String },
    /// Import links, a subscription body (file / `-`), or a subscription URL (detected, or forced with `--sub`)
    Import {
        input: String,
        /// Treat INPUT as a subscription URL and create a subscription group
        #[arg(long)]
        sub: bool,
        /// Import an http(s) URL as an HTTP proxy profile, not as a subscription
        #[arg(long, conflicts_with = "sub")]
        proxy_link: bool,
        /// Group name for --sub
        #[arg(long)]
        name: Option<String>,
    },
    /// Re-download every subscription group
    Update,
    /// List groups and profiles
    List,
    /// Remove profiles by id
    Remove { ids: Vec<u64> },
    /// Print the generated sing-box config for a profile
    Gen { id: u64 },
    /// Connect with a profile (id or share link) until Ctrl-C
    Run {
        target: String,
        /// Enable TUN mode for this run
        #[arg(long, conflicts_with = "no_tun")]
        tun: bool,
        /// Disable TUN mode for this run, even if the settings turn it on
        #[arg(long)]
        no_tun: bool,
        /// Set the system proxy for this run
        #[arg(long, conflicts_with = "no_system_proxy")]
        system_proxy: bool,
        /// Leave the system proxy alone for this run, even if the settings turn it on
        #[arg(long)]
        no_system_proxy: bool,
        /// Exit after N seconds (for scripts and CI)
        #[arg(long)]
        duration: Option<u64>,
    },
    /// URL-test profiles (a group id, or all)
    Test { group: Option<u64> },
    /// sing-box core management
    Core {
        #[command(subcommand)]
        cmd: CoreCmd,
    },
    /// Grant the core the privileges TUN mode needs
    Grant,
    /// Check for newer sboxrust and sing-box releases; `--apply` installs a newer sboxrust
    Upgrade {
        #[arg(long)]
        apply: bool,
    },
    /// System proxy
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    /// Rule sets (geoip/geosite) used by the routing settings
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    /// Print a shell completion script, e.g. `sbox completions bash > ~/.local/share/bash-completion/completions/sbox`
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
enum ProxyCmd {
    /// Turn the system proxy off (e.g. after sboxrust was killed while it was on)
    Off,
}

#[derive(Subcommand)]
enum RulesCmd {
    /// Download (again) every rule set the current settings use
    Update,
}

#[derive(Subcommand)]
enum CoreCmd {
    /// Show the core in use and its version
    Info,
    /// Download sing-box (default: the version sboxrust was built for; `latest` for the newest release)
    Install { version: Option<String> },
}

fn read_input(input: &str) -> Result<String> {
    if input == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    if !input.contains("://") && std::path::Path::new(input).is_file() {
        return Ok(std::fs::read_to_string(input)?);
    }
    Ok(input.to_owned())
}

/// Fetches a subscription and parses it; an error when nothing usable came back, so a provider's error page
/// never empties a group.
fn fetch_subscription(
    url: &str,
    user_agent: &str,
    proxy: Option<&str>,
) -> Result<(sub::Fetched, sub::Imported)> {
    let f = sub::fetch(url, user_agent, proxy)?;
    let r = sub::parse_text(&f.body);
    if r.profiles.is_empty() {
        bail!(
            "no usable profiles{}",
            r.errors
                .first()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default()
        );
    }
    Ok((f, r))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // `sbox list | head` ends quietly instead of panicking on the closed pipe. Not for `run`: it has to stop the
    // core and clear the system proxy on its way out.
    #[cfg(unix)]
    if !matches!(cli.cmd, Cmd::Run { .. }) {
        // SAFETY: only restores the default action, before any other thread exists.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    if let Cmd::Completions { shell } = cli.cmd {
        clap_complete::generate(shell, &mut Cli::command(), "sbox", &mut std::io::stdout());
        return Ok(());
    }
    let data_dir = paths::data_dir(cli.data_dir.as_deref());
    std::fs::create_dir_all(&data_dir)?;
    let (mut settings, settings_error) = Settings::load_checked(&data_dir);
    if let Some(e) = settings_error {
        eprintln!("warning: {e}");
    }
    let proxy = cli.proxy.as_deref();
    match cli.cmd {
        Cmd::Completions { .. } => unreachable!("handled above"),
        Cmd::Parse { input } => {
            let r = sub::parse_text(&read_input(&input)?);
            let out: Vec<serde_json::Value> = r
                .profiles
                .iter()
                .map(|p| serde_json::json!({"name": p.name, "outbound": p.outbound, "extra": p.extra}))
                .collect();
            println!("{}", serde_json::to_string_pretty(&out)?);
            for e in r.errors {
                eprintln!("skipped: {e}");
            }
        }
        Cmd::Import {
            input,
            sub: is_sub,
            proxy_link,
            name,
        } => {
            let mut store = Store::load(&data_dir)?;
            // A lone http(s) URL with a path is a subscription, as in the GUI.
            let is_sub = is_sub || (!proxy_link && sub::is_subscription_url(input.trim()));
            if is_sub {
                let input = input.trim().to_owned();
                let (f, r) = fetch_subscription(&input, &settings.subscription_user_agent, proxy)?;
                let gname = name.or(f.title).unwrap_or_else(|| "Subscription".into());
                let g = store.add_group(&gname, &input);
                let n = r.profiles.len();
                store.replace_group_profiles(g, r.profiles);
                if let Some(gr) = store.group_mut(g) {
                    gr.info = f.info;
                    gr.updated_at = sbox_core::util::now_secs();
                }
                println!("group {g} \"{gname}\": {n} profiles");
                for e in r.errors {
                    eprintln!("skipped: {e}");
                }
            } else {
                let r = sub::parse_text(&read_input(&input)?);
                if r.profiles.is_empty() {
                    bail!(
                        "nothing imported{}",
                        r.errors
                            .first()
                            .map(|e| format!(": {e}"))
                            .unwrap_or_default()
                    );
                }
                let (fresh, duplicates) =
                    store.without_duplicates(sbox_core::model::DEFAULT_GROUP, r.profiles);
                let ids = store.add_profiles(sbox_core::model::DEFAULT_GROUP, fresh);
                println!("imported {} profiles: {ids:?}", ids.len());
                if duplicates > 0 {
                    println!("{duplicates} already there");
                }
                for e in r.errors {
                    eprintln!("skipped: {e}");
                }
            }
            store.save()?;
        }
        Cmd::Update => {
            let mut store = Store::load(&data_dir)?;
            let groups: Vec<(u64, String, String)> = store
                .groups
                .iter()
                .filter(|g| !g.url.is_empty())
                .map(|g| {
                    let ua = if g.user_agent.trim().is_empty() {
                        settings.subscription_user_agent.clone()
                    } else {
                        g.user_agent.trim().to_owned()
                    };
                    (g.id, g.url.clone(), ua)
                })
                .collect();
            let mut failed = 0;
            for (id, url, ua) in groups {
                // A failure (including an empty or unreadable answer) keeps the group's profiles.
                match fetch_subscription(&url, &ua, proxy) {
                    Ok((f, r)) => {
                        println!("group {id}: {} profiles", r.profiles.len());
                        store.replace_group_profiles(id, r.profiles);
                        if let Some(g) = store.group_mut(id) {
                            g.info = f.info;
                            g.updated_at = sbox_core::util::now_secs();
                        }
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("group {id}: {e:#}");
                    }
                }
            }
            store.save()?;
            if failed > 0 {
                bail!("{failed} subscription(s) could not be updated");
            }
        }
        Cmd::List => {
            let store = Store::load(&data_dir)?;
            for g in &store.groups {
                println!(
                    "[{}] {}{}",
                    g.id,
                    g.name,
                    if g.url.is_empty() {
                        String::new()
                    } else {
                        format!("  ({})", g.url)
                    }
                );
                for p in store.in_group(g.id) {
                    let lat = match p.latency {
                        Some(l) if l >= 0 => format!("{l} ms"),
                        Some(_) => "fail".into(),
                        None => String::new(),
                    };
                    let sel = if store.selected == Some(p.id) {
                        "*"
                    } else {
                        " "
                    };
                    println!(
                        "  {sel}{:>5}  {:<12} {:<30} {:<28} {lat}",
                        p.id,
                        p.kind(),
                        p.name,
                        p.address()
                    );
                }
            }
        }
        Cmd::Remove { ids } => {
            let mut store = Store::load(&data_dir)?;
            store.remove_profiles(&ids);
            store.save()?;
        }
        Cmd::Gen { id } => {
            let store = Store::load(&data_dir)?;
            let p = store
                .profile(id)
                .ok_or_else(|| anyhow!("no profile {id}"))?;
            let have = |r: &config::RuleSetRef| {
                let p = download::rule_set_path(&data_dir, r);
                p.exists().then_some(p)
            };
            let out = config::build(&config::BuildInput {
                settings: &settings,
                profiles: store.in_group(p.group).collect(),
                selected: id,
                clash_api: Some((9090, "secret".into())),
                rule_set_path: &have,
            })?;
            println!("{}", serde_json::to_string_pretty(&out.config)?);
            for m in out.missing_rule_sets {
                eprintln!("missing rule set (not downloaded): {}", m.0);
            }
        }
        Cmd::Run {
            target,
            tun,
            no_tun,
            system_proxy,
            no_system_proxy,
            duration,
        } => {
            // A core or system proxy left behind by an earlier run that was killed.
            for m in session::recover(&data_dir) {
                eprintln!("{m}");
            }
            let core = session::locate_core(&settings, &data_dir)?;
            let mut store = Store::load(&data_dir)?;
            let id = match target.parse::<u64>() {
                Ok(id) => id,
                Err(_) => {
                    let p = link::parse(&target)?;
                    // A throwaway group so the store is not modified on disk.
                    let g = store.add_group("cli", "");
                    store.add_profiles(g, vec![p])[0]
                }
            };
            settings.tun = (settings.tun || tun) && !no_tun;
            settings.system_proxy = (settings.system_proxy || system_proxy) && !no_system_proxy;
            let wanted = config::wanted_rule_sets(&settings);
            let missing: Vec<_> = wanted
                .into_iter()
                .filter(|r| !download::rule_set_path(&data_dir, r).exists())
                .collect();
            if !missing.is_empty() {
                eprintln!("downloading {} rule sets…", missing.len());
                for e in
                    download::download_rule_sets(&data_dir, &missing, &settings.rule_set_url, proxy)
                {
                    eprintln!("  {e}");
                }
            }
            let (tx, rx) = mpsc::channel::<String>();
            std::thread::spawn(move || {
                for l in rx {
                    eprintln!("{l}");
                }
            });
            let s = session::Session::start(session::StartOptions {
                core: &core,
                data_dir: &data_dir,
                settings: &settings,
                store: &store,
                selected: id,
                logs: tx,
            })
            .map_err(|e| {
                if e.downcast_ref::<session::NeedPrivileges>().is_none() {
                    e
                } else if cfg!(windows) {
                    anyhow!("{e}. Run sbox from a terminal started as administrator")
                } else {
                    anyhow!("{e}. Run `sbox grant` first")
                }
            })?;
            if let Some(r) = &s.fallback_reason {
                eprintln!("note: group config rejected, running the profile alone: {r}");
            }
            for w in &s.warnings {
                eprintln!("warning: {w}");
            }
            eprintln!(
                "connected: mixed proxy on 127.0.0.1:{}{} — Ctrl-C to stop",
                s.mixed_port,
                if s.tun { " + TUN" } else { "" }
            );
            let session = Arc::new(Mutex::new(Some(s)));
            let (stop_tx, stop_rx) = mpsc::channel::<()>();
            let st = stop_tx.clone();
            ctrlc::set_handler(move || {
                let _ = st.send(());
            })?;
            if let Some(d) = duration {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(d));
                    let _ = stop_tx.send(());
                });
            }
            loop {
                if stop_rx
                    .recv_timeout(std::time::Duration::from_millis(500))
                    .is_ok()
                {
                    break;
                }
                let mut g = session.lock().unwrap();
                if let Some(code) = g.as_mut().and_then(|s| s.exited()) {
                    let detail = g.as_ref().map(|s| s.failure_detail()).unwrap_or_default();
                    if let Some(s) = g.take() {
                        s.stop();
                    }
                    bail!("sing-box exited with code {code}\n{detail}");
                }
            }
            if let Some(s) = session.lock().unwrap().take() {
                s.stop();
            }
            eprintln!("stopped");
        }
        Cmd::Test { group } => {
            let core = session::locate_core(&settings, &data_dir)?;
            let mut store = Store::load(&data_dir)?;
            let profiles: Vec<&sbox_core::model::Profile> = store
                .profiles
                .iter()
                .filter(|p| group.is_none_or(|g| p.group == g))
                .collect();
            if profiles.is_empty() {
                bail!("no profiles to test");
            }
            let results = Mutex::new(Vec::new());
            latency::test_standalone(
                &core,
                &session::run_dir(&data_dir).join("test"),
                &profiles,
                &settings.test_url,
                settings.test_timeout_ms,
                &|id, r| {
                    match &r {
                        Ok(ms) => println!("{id:>6}  {ms} ms"),
                        Err(e) => println!("{id:>6}  error: {e}"),
                    }
                    results
                        .lock()
                        .unwrap()
                        .push((id, r.map(|m| m as i64).unwrap_or(-1)));
                },
            )?;
            let results = results.into_inner().unwrap();
            let ok = results.iter().filter(|(_, l)| *l >= 0).count();
            for (id, l) in &results {
                if let Some(p) = store.profile_mut(*id) {
                    p.latency = Some(*l);
                }
            }
            store.save()?;
            if ok == 0 {
                bail!("every test failed");
            }
        }
        Cmd::Core { cmd } => match cmd {
            CoreCmd::Info => {
                let core = session::locate_core(&settings, &data_dir)?;
                println!("{}", core.display());
                println!("version {}", sbox_core::process::version(&core)?);
                println!(
                    "TUN privileges: {}",
                    if sbox_core::privilege::core_has_privileges(&core) {
                        "yes"
                    } else {
                        "no"
                    }
                );
            }
            CoreCmd::Install { version } => {
                let v = match version.as_deref() {
                    None => sbox_core::SING_BOX_VERSION.to_owned(),
                    Some("latest") => download::latest_core_version(proxy)?,
                    Some(v) => v.trim_start_matches('v').to_owned(),
                };
                // Replace the core in use, in its own folder (see `paths::core_update_target`).
                let in_use = session::locate_core(&settings, &data_dir).ok();
                let target =
                    paths::core_update_target(in_use.as_deref(), &settings.core_path, &data_dir)
                        .context(
                            "a custom core path is set in settings; update that core yourself",
                        )?;
                eprintln!("downloading sing-box {v} for {}…", download::platform()?);
                let p = match target {
                    paths::CoreTarget::Dir(dir) => download::install_core(&v, &dir, proxy)?,
                    paths::CoreTarget::Privileged(dir) => {
                        download::install_core_privileged(&v, &dir, proxy)?
                    }
                };
                println!("installed {}", p.display());
            }
        },
        Cmd::Upgrade { apply } => {
            match session::locate_core(&settings, &data_dir)
                .and_then(|c| sbox_core::process::version(&c))
            {
                Ok(v) => println!("sing-box in use: {v}"),
                Err(e) => println!("sing-box in use: none ({e})"),
            }
            // One check failing doesn't hide the other's answer.
            match download::latest_core_version(proxy) {
                Ok(latest) => println!("sing-box latest:  {latest}"),
                Err(e) => eprintln!("sing-box latest:  unknown ({e:#})"),
            }
            println!("sboxrust:         {}", sbox_core::selfupdate::CURRENT);
            match sbox_core::selfupdate::check(proxy)? {
                None => println!("sboxrust is up to date"),
                Some(r) => {
                    println!("sboxrust {} is available: {}", r.version, r.url);
                    if apply {
                        let bytes = sbox_core::selfupdate::download(&r, proxy)?;
                        sbox_core::selfupdate::install(&r, &bytes)?;
                        println!("installed sboxrust {}", r.version);
                    }
                }
            }
        }
        Cmd::Grant => {
            let core = session::locate_core(&settings, &data_dir)?;
            eprintln!("{}", sbox_core::privilege::grant_description());
            // On macOS the bundled core is copied to the data folder first, as the GUI does.
            let granted = sbox_core::privilege::grant_core(
                &core,
                &paths::managed_core(&data_dir),
                !settings.core_path.trim().is_empty(),
            )?;
            println!("done: {}", granted.display());
        }
        Cmd::Proxy { cmd: ProxyCmd::Off } => {
            session::clear_system_proxy(&data_dir)?;
            println!("system proxy off");
        }
        Cmd::Rules {
            cmd: RulesCmd::Update,
        } => {
            let wanted = config::wanted_rule_sets(&settings);
            if wanted.is_empty() {
                println!("the current settings use no rule sets");
                return Ok(());
            }
            let errors =
                download::download_rule_sets(&data_dir, &wanted, &settings.rule_set_url, proxy);
            println!(
                "{} of {} rule sets updated",
                wanted.len() - errors.len(),
                wanted.len()
            );
            for e in &errors {
                eprintln!("  {e}");
            }
            if !errors.is_empty() {
                bail!("{} rule set(s) could not be downloaded", errors.len());
            }
        }
    }
    Ok(())
}
