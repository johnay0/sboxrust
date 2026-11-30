//! One connection: config → `sing-box check` → `sing-box run` → Clash API → system proxy.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::api::ClashApi;
use crate::config::{self, BuildInput, PROXY_TAG, RuleSetRef, profile_tag};
use crate::download::rule_set_path;
use crate::model::{Profile, Store};
use crate::process::{CoreProcess, check, wait_port};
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
}

pub fn run_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("run")
}

impl Session {
    pub fn start(o: StartOptions) -> Result<Session> {
        let s = o.settings;
        let sel = o
            .store
            .profile(o.selected)
            .ok_or_else(|| anyhow!("the selected profile no longer exists"))?;
        if s.tun && !crate::privilege::core_has_privileges(o.core) {
            return Err(NeedPrivileges.into());
        }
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
        };
        if s.system_proxy {
            session.set_system_proxy(true)?;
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
        if on {
            crate::sysproxy::set("127.0.0.1", self.mixed_port)?;
        } else if self.system_proxy {
            crate::sysproxy::clear()?;
        }
        self.system_proxy = on;
        Ok(())
    }

    pub fn exited(&mut self) -> Option<i32> {
        self.proc.as_mut().and_then(CoreProcess::exited)
    }

    pub fn pid(&self) -> Option<u32> {
        self.proc.as_ref().map(CoreProcess::pid)
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if self.system_proxy {
            let _ = crate::sysproxy::clear();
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
