//! One connection: config → `sing-box check` → `sing-box run` → Clash API → system proxy.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::api::ClashApi;
use crate::config::{self, BuildInput, PROXY_TAG, RuleSetRef, profile_tag};
use crate::download::rule_set_path;
use crate::model::{Profile, Store};
use crate::process::{CoreProcess, check, check_version, ensure_port_free, wait_port};
use crate::settings::Settings;
use crate::util::{free_port, random_secret, write_atomic};

/// Most profiles put in one config, so switching inside a group needs no restart.
const MAX_PROFILES: usize = 500;

/// Returned (inside `anyhow::Error`) when TUN is on but the core lacks the privileges for it.
#[derive(Debug)]
pub struct NeedPrivileges;

impl std::fmt::Display for NeedPrivileges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TUN mode needs elevated privileges for the sing-box core")
    }
}

impl std::error::Error for NeedPrivileges {}

pub struct StartOptions<'a> {
    pub core: &'a Path,
    pub data_dir: &'a Path,
    pub settings: &'a Settings,
    pub store: &'a Store,
    pub selected: u64,
    pub logs: Sender<String>,
}

pub struct Session {
    proc: Option<CoreProcess>,
    pub api: ClashApi,
    /// Profiles in the running config.
    pub included: Vec<u64>,
    pub selected: u64,
    pub system_proxy: bool,
    pub tun: bool,
    pub mixed_port: u16,
    pub missing_rule_sets: Vec<RuleSetRef>,
    pub config_path: PathBuf,
    /// Set when the group's config was rejected and only the selected profile is running.
    pub fallback_reason: Option<String>,
    /// Problems that did not stop the connection (e.g. the system proxy could not be set).
    pub warnings: Vec<String>,
    run_dir: PathBuf,
}

pub fn run_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("run")
}

/// In the run folder while sboxrust has the system proxy pointed at its port: `<pid> <port>`.
const SYSPROXY_MARKER: &str = "sysproxy.active";

/// Undoes what an earlier sboxrust (or `sbox run`) left behind when it died without cleaning up: stops its cores
/// and clears the system proxy it had set. Leaves alone what a still-running copy owns. Returns what was done.
pub fn recover(data_dir: &Path) -> Vec<String> {
    let run = run_dir(data_dir);
    let mut out = crate::process::reap_orphans(&run);
    let marker = run.join(SYSPROXY_MARKER);
    if let Ok(text) = std::fs::read_to_string(&marker) {
        let owner = text
            .split_whitespace()
            .next()
            .and_then(|t| t.parse::<u32>().ok());
        if owner.is_none_or(|o| o != std::process::id() && !crate::process::process_alive(o)) {
            match crate::sysproxy::clear() {
                Ok(()) => {
                    out.push("Turned off the system proxy left on by an earlier sboxrust".into())
                }
                Err(e) => out.push(format!(
                    "The system proxy left on by an earlier sboxrust could not be turned off: {e:#}"
                )),
            }
            let _ = std::fs::remove_file(&marker);
        }
    }
    out
}

/// Turns the system proxy off, whoever set it (`sbox proxy off`).
pub fn clear_system_proxy(data_dir: &Path) -> Result<()> {
    crate::sysproxy::clear()?;
    let _ = std::fs::remove_file(run_dir(data_dir).join(SYSPROXY_MARKER));
    Ok(())
}

impl Session {
    pub fn start(o: StartOptions) -> Result<Session> {
        let s = o.settings;
        let sel = o
            .store
            .profile(o.selected)
            .ok_or_else(|| anyhow!("the selected profile no longer exists"))?;
        check_version(o.core)?;
        if s.tun && !crate::privilege::core_has_privileges(o.core) {
            return Err(NeedPrivileges.into());
        }
        ensure_port_free(s.mixed_port, s.allow_lan)?;
        let mut group: Vec<&Profile> = o.store.in_group(sel.group).take(MAX_PROFILES).collect();
        if !group.iter().any(|p| p.id == sel.id) {
            group.push(sel);
        }
        let run_dir = run_dir(o.data_dir);
        std::fs::create_dir_all(&run_dir)?;
        let config_path = run_dir.join("config.json");
        let clash_port = free_port()?;
        let secret = random_secret();
        let have = |r: &RuleSetRef| {
            let p = rule_set_path(o.data_dir, r);
            p.exists().then_some(p)
        };
        let build = |profiles: Vec<&Profile>| {
            config::build(&BuildInput {
                settings: s,
                profiles,
                selected: sel.id,
                clash_api: Some((clash_port, secret.clone())),
                rule_set_path: &have,
            })
        };
        let mut out = build(group.clone())?;
        write_atomic(
            &config_path,
            serde_json::to_string_pretty(&out.config)?.as_bytes(),
        )?;
        let mut included: Vec<u64> = group.iter().map(|p| p.id).collect();
        let mut fallback_reason = None;
        if let Err(e) = check(o.core, &config_path) {
            if group.len() == 1 {
                return Err(e.context("sing-box rejected the configuration"));
            }
            // Some other profile in the group is invalid: run the selected one alone.
            out = build(vec![sel])?;
            write_atomic(
                &config_path,
                serde_json::to_string_pretty(&out.config)?.as_bytes(),
            )?;
            check(o.core, &config_path).context("sing-box rejected the configuration")?;
            included = vec![sel.id];
            fallback_reason = Some(e.to_string());
        }
        let mut proc = CoreProcess::start(o.core, &config_path, &run_dir, o.logs)?;
        let api = ClashApi::new(clash_port, &secret);
        let ready = wait_port(&mut proc, s.mixed_port, Duration::from_secs(15))
            .and_then(|_| api.wait_ready(Duration::from_secs(5)));
        if let Err(e) = ready {
            proc.stop();
            return Err(e);
        }
        let _ = api.select(PROXY_TAG, &profile_tag(sel.id));
        let mut session = Session {
            proc: Some(proc),
            api,
            included,
            selected: sel.id,
            system_proxy: false,
            tun: s.tun,
            mixed_port: s.mixed_port,
            missing_rule_sets: out.missing_rule_sets,
            config_path,
            fallback_reason,
            warnings: Vec::new(),
            run_dir,
        };
        if crate::process::shutting_down() {
            anyhow::bail!("sboxrust is exiting");
        }
        // A system proxy that can't be set (e.g. a desktop without proxy settings) doesn't stop the connection:
        // the mixed port works without it.
        if s.system_proxy
            && let Err(e) = session.set_system_proxy(true)
        {
            session
                .warnings
                .push(format!("The system proxy could not be set: {e:#}"));
        }
        Ok(session)
    }

    /// Switches to `id` through the selector; `false` if it is not in the running config (restart needed).
    pub fn switch(&mut self, id: u64) -> Result<bool> {
        if !self.included.contains(&id) {
            return Ok(false);
        }
        self.api.select(PROXY_TAG, &profile_tag(id))?;
        self.selected = id;
        Ok(true)
    }

    pub fn set_system_proxy(&mut self, on: bool) -> Result<()> {
        let marker = self.run_dir.join(SYSPROXY_MARKER);
        if on {
            // Recorded first, so a crash halfway through still gets cleaned up (here on drop, or by `recover`).
            let _ = std::fs::write(
                &marker,
                format!("{} {}\n", std::process::id(), self.mixed_port),
            );
            self.system_proxy = true;
            if let Err(e) = crate::sysproxy::set("127.0.0.1", self.mixed_port) {
                // Undo whatever part was applied.
                let _ = crate::sysproxy::clear();
                self.system_proxy = false;
                let _ = std::fs::remove_file(&marker);
                return Err(e);
            }
        } else if self.system_proxy {
            crate::sysproxy::clear()?;
            self.system_proxy = false;
            let _ = std::fs::remove_file(&marker);
        }
        Ok(())
    }

    pub fn exited(&mut self) -> Option<i32> {
        self.proc.as_mut().and_then(CoreProcess::exited)
    }

    /// The core's last error lines, to explain an unexpected exit.
    pub fn failure_detail(&self) -> String {
        self.proc
            .as_ref()
            .map(CoreProcess::failure_detail)
            .unwrap_or_default()
    }

    pub fn pid(&self) -> Option<u32> {
        self.proc.as_ref().map(CoreProcess::pid)
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if self.system_proxy {
            if crate::sysproxy::clear().is_ok() {
                let _ = std::fs::remove_file(self.run_dir.join(SYSPROXY_MARKER));
            }
            self.system_proxy = false;
        }
        if let Some(p) = self.proc.take() {
            p.stop();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolves the core path or explains how to get one.
pub fn locate_core(settings: &Settings, data_dir: &Path) -> Result<PathBuf> {
    crate::paths::find_core(&settings.core_path, data_dir).ok_or_else(|| {
        anyhow!(
            "sing-box core not found. Download it in Settings → Core, or put {} next to sboxrust",
            crate::paths::CORE_NAME
        )
    })
}
