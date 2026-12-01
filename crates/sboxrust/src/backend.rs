//! Background work. Every slow operation runs on its own thread and reports back through [`Event`]s, which the
//! UI drains each frame; the UI thread never blocks on the network or the core.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sbox_core::api::{ClashApi, Connections, Traffic};
use sbox_core::config::RuleSetRef;
use sbox_core::link::Parsed;
use sbox_core::model::{Profile, Store};
use sbox_core::session::{Session, StartOptions};
use sbox_core::settings::Settings;
use sbox_core::sub::SubInfo;
use sbox_core::{download, latency, session};

pub enum Event {
    Log(String),
    Connected(Result<ConnectedInfo, ConnectError>),
    Stopped,
    CoreExited(i32),
    Traffic(Traffic),
    Latency(u64, Result<u64, String>),
    LatencyDone,
    SubUpdated {
        group: u64,
        result: Result<SubResult, String>,
    },
    Connections(Connections),
    CoreInstalled(Result<PathBuf, String>),
    CoreVersion(Result<CoreInfo, String>),
    /// The newest stable sing-box release on GitHub.
    LatestCore(Result<String, String>),
    /// A newer sboxrust release, if any.
    AppUpdate(Result<Option<sbox_core::selfupdate::Release>, String>),
    /// The new sboxrust version is installed; start it and exit.
    AppUpdated(Result<sbox_core::selfupdate::Relaunch, String>),
    RuleSetsDownloaded {
        errors: Vec<String>,
        reconnect: bool,
    },
    Granted(Result<(), String>),
    Notice(String),
    Error(String),
}

/// The sing-box binary sboxrust will run.
#[derive(Clone)]
pub struct CoreInfo {
    pub version: String,
    pub path: PathBuf,
    pub origin: CoreOrigin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CoreOrigin {
    /// Shipped next to sboxrust in the release package.
    Bundled,
    /// Downloaded by sboxrust into the data folder.
    Downloaded,
    /// Set in Settings → Core.
    Custom,
    /// Found on PATH.
    System,
}

impl CoreOrigin {
    pub fn label(self) -> &'static str {
        match self {
            CoreOrigin::Bundled => "bundled",
            CoreOrigin::Downloaded => "downloaded",
            CoreOrigin::Custom => "custom path",
            CoreOrigin::System => "from PATH",
        }
    }
}

pub struct ConnectedInfo {
    pub included: Vec<u64>,
    pub selected: u64,
    pub missing_rule_sets: Vec<RuleSetRef>,
    pub fallback_reason: Option<String>,
}

pub enum ConnectError {
    NeedPrivileges,
    Other(String),
}

pub struct SubResult {
    pub profiles: Vec<Parsed>,
    pub info: Option<SubInfo>,
    pub title: Option<String>,
    pub errors: Vec<String>,
}

pub struct Backend {
    tx: Sender<Event>,
    pub rx: Receiver<Event>,
    ctx: egui::Context,
    pub data_dir: PathBuf,
    session: Arc<Mutex<Option<Session>>>,
    traffic_stop: Arc<AtomicBool>,
    pub busy_connecting: bool,
}

impl Backend {
    pub fn new(ctx: egui::Context, data_dir: PathBuf) -> Self {
        let (tx, rx) = channel();
        Self {
            tx,
            rx,
            ctx,
            data_dir,
            session: Arc::new(Mutex::new(None)),
            traffic_stop: Arc::new(AtomicBool::new(false)),
            busy_connecting: false,
        }
    }

    fn spawn(&self, f: impl FnOnce(Sender<Event>) + Send + 'static) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            // Wake the UI on every event.
            let (inner_tx, inner_rx) = channel::<Event>();
            let fwd = std::thread::spawn(move || {
                for e in inner_rx {
                    if tx.send(e).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
            });
            f(inner_tx);
            let _ = fwd.join();
        });
    }

    pub fn api(&self) -> Option<ClashApi> {
        self.session.lock().ok()?.as_ref().map(|s| s.api.clone())
    }

    pub fn connect(&mut self, settings: Settings, store: Store, selected: u64) {
        if self.busy_connecting {
            return;
        }
        self.busy_connecting = true;
        self.stop_traffic();
        let data_dir = self.data_dir.clone();
        let slot = self.session.clone();
        let stop = Arc::new(AtomicBool::new(false));
        self.traffic_stop = stop.clone();
        self.spawn(move |tx| {
            // Replace any running session first.
            if let Some(old) = slot.lock().unwrap().take() {
                old.stop();
            }
            let core = match session::locate_core(&settings, &data_dir) {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(Event::Connected(Err(ConnectError::Other(e.to_string()))));
                    return;
                }
            };
            let (log_tx, log_rx) = channel::<String>();
            let tx_logs = tx.clone();
            std::thread::spawn(move || {
                for l in log_rx {
                    if tx_logs.send(Event::Log(l)).is_err() {
                        break;
                    }
                }
            });
            let result = Session::start(StartOptions {
                core: &core,
                data_dir: &data_dir,
                settings: &settings,
                store: &store,
                selected,
                logs: log_tx,
            });
            match result {
                Ok(s) => {
                    let info = ConnectedInfo {
                        included: s.included.clone(),
                        selected: s.selected,
                        missing_rule_sets: s.missing_rule_sets.clone(),
                        fallback_reason: s.fallback_reason.clone(),
                    };
                    let api = s.api.clone();
                    *slot.lock().unwrap() = Some(s);
                    let _ = tx.send(Event::Connected(Ok(info)));
                    // Traffic stream + exit watch.
                    let tx2 = tx.clone();
                    let stop2 = stop.clone();
                    std::thread::spawn(move || {
                        let _ = api.stream_traffic(stop2, |t| {
                            let _ = tx2.send(Event::Traffic(t));
                        });
                    });
                    while !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(500));
                        let mut guard = slot.lock().unwrap();
                        let Some(s) = guard.as_mut() else { break };
                        if let Some(code) = s.exited() {
                            if let Some(s) = guard.take() {
                                s.stop();
                            }
                            let _ = tx.send(Event::CoreExited(code));
                            break;
                        }
                    }
                }
                Err(e) => {
                    let err = if e.downcast_ref::<session::NeedPrivileges>().is_some() {
                        ConnectError::NeedPrivileges
                    } else {
                        ConnectError::Other(format!("{e:#}"))
                    };
                    let _ = tx.send(Event::Connected(Err(err)));
                }
            }
        });
    }

    fn stop_traffic(&mut self) {
        self.traffic_stop.store(true, Ordering::Relaxed);
    }

    pub fn disconnect(&mut self) {
        self.stop_traffic();
        let slot = self.session.clone();
        self.spawn(move |tx| {
            if let Some(s) = slot.lock().unwrap().take() {
                s.stop();
            }
            let _ = tx.send(Event::Stopped);
        });
    }

    /// Stops synchronously (app exit), so the system proxy is cleared before the process ends.
    pub fn shutdown(&mut self) {
        self.stop_traffic();
        if let Ok(mut g) = self.session.lock()
            && let Some(s) = g.take()
        {
            s.stop();
        }
    }

    /// Switches profile inside the running config. Returns false when a restart is needed.
    pub fn switch(&self, id: u64) -> bool {
        let mut g = self.session.lock().unwrap();
        match g.as_mut() {
            Some(s) => match s.switch(id) {
                Ok(true) => true,
                Ok(false) => false,
                Err(e) => {
                    let _ = self.tx.send(Event::Error(format!("switch failed: {e:#}")));
                    false
                }
            },
            None => false,
        }
    }

    pub fn set_mode(&self, mode: &'static str) {
        if let Some(api) = self.api() {
            self.spawn(move |tx| {
                if let Err(e) = api.set_mode(mode) {
                    let _ = tx.send(Event::Error(format!("mode: {e:#}")));
                }
            });
        }
    }

    pub fn set_system_proxy(&self, on: bool) {
        let slot = self.session.clone();
        self.spawn(move |tx| {
            if let Some(s) = slot.lock().unwrap().as_mut()
                && let Err(e) = s.set_system_proxy(on)
            {
                let _ = tx.send(Event::Error(format!("system proxy: {e:#}")));
            }
        });
    }

    pub fn test_latency(&self, settings: &Settings, profiles: Vec<Profile>, running_ids: Vec<u64>) {
        let url = settings.test_url.clone();
        let timeout = settings.test_timeout_ms;
        let api = self.api();
        let core = session::locate_core(settings, &self.data_dir);
        let work = session::run_dir(&self.data_dir).join("test");
        self.spawn(move |tx| {
            let report = |id: u64, r: anyhow::Result<u64>| {
                let _ = tx.send(Event::Latency(id, r.map_err(|e| short_err(&e))));
            };
            // Profiles in the running config go through its API; the rest through a temporary core.
            let (live, other): (Vec<Profile>, Vec<Profile>) = profiles
                .into_iter()
                .partition(|p| api.is_some() && running_ids.contains(&p.id));
            if let Some(api) = &api
                && !live.is_empty()
            {
                let ids: Vec<u64> = live.iter().map(|p| p.id).collect();
                latency::test_via_api(api, &ids, &url, timeout, &report);
            }
            if !other.is_empty() {
                match &core {
                    Ok(core) => {
                        let refs: Vec<&Profile> = other.iter().collect();
                        if let Err(e) =
                            latency::test_standalone(core, &work, &refs, &url, timeout, &report)
                        {
                            let _ = tx.send(Event::Error(format!("latency test: {e:#}")));
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Event::Error(e.to_string()));
                    }
                }
            }
            let _ = tx.send(Event::LatencyDone);
        });
    }

    pub fn update_subscription(
        &self,
        group: u64,
        url: String,
        user_agent: String,
        proxy: Option<String>,
    ) {
        self.spawn(move |tx| {
            let result = sbox_core::sub::fetch(&url, &user_agent, proxy.as_deref())
                .or_else(|e| {
                    // Retry directly if the proxy path failed.
                    if proxy.is_some() {
                        sbox_core::sub::fetch(&url, &user_agent, None)
                    } else {
                        Err(e)
                    }
                })
                .map(|f| {
                    let r = sbox_core::sub::parse_text(&f.body);
                    SubResult {
                        profiles: r.profiles,
                        info: f.info,
                        title: f.title,
                        errors: r.errors,
                    }
                })
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::SubUpdated { group, result });
        });
    }

    pub fn poll_connections(&self) {
        if let Some(api) = self.api() {
            self.spawn(move |tx| {
                if let Ok(c) = api.connections() {
                    let _ = tx.send(Event::Connections(c));
                }
            });
        }
    }

    pub fn close_connection(&self, id: Option<String>) {
        if let Some(api) = self.api() {
            self.spawn(move |_| {
                let _ = match id {
                    Some(id) => api.close_connection(&id),
                    None => api.close_all_connections(),
                };
            });
        }
    }

    pub fn install_core(&self, version: Option<String>, proxy: Option<String>) {
        let dir = sbox_core::paths::managed_core(&self.data_dir)
            .parent()
            .map(PathBuf::from)
            .unwrap_or_default();
        self.spawn(move |tx| {
            let r = (|| {
                let v = match version {
                    Some(v) => v,
                    None => download::latest_core_version(proxy.as_deref())?,
                };
                let _ = tx.send(Event::Notice(format!("Downloading sing-box {v}…")));
                download::install_core(&v, &dir, proxy.as_deref())
            })();
            let _ = tx.send(Event::CoreInstalled(r.map_err(|e| format!("{e:#}"))));
        });
    }

    pub fn query_core_version(&self, settings: &Settings) {
        let core = session::locate_core(settings, &self.data_dir);
        let custom = !settings.core_path.trim().is_empty();
        let managed = sbox_core::paths::managed_core(&self.data_dir);
        let exe_dir = sbox_core::paths::exe_dir();
        self.spawn(move |tx| {
            let r = core
                .and_then(|path| {
                    let mut path = path;
                    let mut version = sbox_core::process::version(&path)?;
                    if !custom
                        && path == managed
                        && let Some(bundled) = bundled_core(exe_dir.as_deref())
                        && let Ok(bv) = sbox_core::process::version(&bundled)
                        && sbox_core::download::compare_versions(&bv, &version)
                            == std::cmp::Ordering::Greater
                    {
                        // The app was updated with a newer core than the one downloaded earlier: use it.
                        if let Some(dir) = managed.parent() {
                            let _ = std::fs::remove_dir_all(dir);
                        }
                        path = bundled;
                        version = bv;
                    }
                    let origin = if custom {
                        CoreOrigin::Custom
                    } else if path == managed {
                        CoreOrigin::Downloaded
                    } else if exe_dir.as_ref().is_some_and(|d| {
                        // The places `paths::find_core` looks next to the executable.
                        let parent = path.parent().and_then(|p| p.canonicalize().ok());
                        [d.clone(), d.join("core"), d.join("../Resources")]
                            .iter()
                            .filter_map(|c| c.canonicalize().ok())
                            .any(|c| Some(c) == parent)
                    }) {
                        CoreOrigin::Bundled
                    } else {
                        CoreOrigin::System
                    };
                    Ok(CoreInfo {
                        version,
                        path,
                        origin,
                    })
                })
                .map_err(|e| e.to_string());
            let _ = tx.send(Event::CoreVersion(r));
        });
    }

    pub fn check_app_update(&self, proxy: Option<String>) {
        self.spawn(move |tx| {
            let r = sbox_core::selfupdate::check(proxy.as_deref())
                .or_else(|e| {
                    if proxy.is_some() {
                        sbox_core::selfupdate::check(None)
                    } else {
                        Err(e)
                    }
                })
                .map_err(|e| e.to_string().lines().next().unwrap_or("failed").to_owned());
            let _ = tx.send(Event::AppUpdate(r));
        });
    }

    /// Downloads and verifies the update (through the proxy while connected), then stops the core and installs.
    pub fn update_app(&mut self, release: sbox_core::selfupdate::Release, proxy: Option<String>) {
        self.stop_traffic();
        let slot = self.session.clone();
        self.spawn(move |tx| {
            let r = (|| {
                let _ = tx.send(Event::Notice(format!(
                    "Downloading sboxrust {}…",
                    release.version
                )));
                let bytes = sbox_core::selfupdate::download(&release, proxy.as_deref())
                    .or_else(|_| sbox_core::selfupdate::download(&release, None))?;
                // The core's files may be replaced: stop it (this also clears the system proxy).
                if let Some(s) = slot.lock().unwrap().take() {
                    s.stop();
                }
                sbox_core::selfupdate::install(&release, &bytes)
            })()
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::AppUpdated(r));
        });
    }

    pub fn check_latest_core(&self, proxy: Option<String>) {
        self.spawn(move |tx| {
            let r = download::latest_core_version(proxy.as_deref())
                .or_else(|e| {
                    // Through the proxy failed (or no proxy): try directly once.
                    if proxy.is_some() {
                        download::latest_core_version(None)
                    } else {
                        Err(e)
                    }
                })
                .map_err(|e| e.to_string().lines().next().unwrap_or("failed").to_owned());
            let _ = tx.send(Event::LatestCore(r));
        });
    }

    pub fn download_rule_sets(
        &self,
        settings: &Settings,
        sets: Vec<RuleSetRef>,
        proxy: Option<String>,
        reconnect: bool,
    ) {
        let data_dir = self.data_dir.clone();
        let template = settings.rule_set_url.clone();
        self.spawn(move |tx| {
            let mut errors =
                download::download_rule_sets(&data_dir, &sets, &template, proxy.as_deref());
            if !errors.is_empty() && proxy.is_some() {
                // Retry the failed ones directly.
                let failed: Vec<RuleSetRef> = sets
                    .iter()
                    .filter(|r| !download::rule_set_path(&data_dir, r).exists())
                    .cloned()
                    .collect();
                errors = download::download_rule_sets(&data_dir, &failed, &template, None);
            }
            let _ = tx.send(Event::RuleSetsDownloaded { errors, reconnect });
        });
    }

    pub fn grant(&self, settings: &Settings) {
        let core = session::locate_core(settings, &self.data_dir);
        let managed = sbox_core::paths::managed_core(&self.data_dir);
        self.spawn(move |tx| {
            let r = core
                .and_then(|c| {
                    // macOS: the core inside the app bundle may be read-only (and must stay intact), so a copy in
                    // the data folder is made setuid instead; it is found before the bundled one.
                    if cfg!(target_os = "macos") && c != managed {
                        if let Some(dir) = managed.parent() {
                            std::fs::create_dir_all(dir)?;
                        }
                        std::fs::copy(&c, &managed)?;
                        return sbox_core::privilege::grant(&managed);
                    }
                    sbox_core::privilege::grant(&c)
                })
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Granted(r));
        });
    }
}

/// The core shipped next to the executable, if any.
fn bundled_core(exe_dir: Option<&std::path::Path>) -> Option<PathBuf> {
    let d = exe_dir?;
    [
        d.join(sbox_core::paths::CORE_NAME),
        d.join("core").join(sbox_core::paths::CORE_NAME),
        d.join("../Resources").join(sbox_core::paths::CORE_NAME),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

fn short_err(e: &anyhow::Error) -> String {
    let s = e.to_string();
    s.lines()
        .next()
        .unwrap_or("error")
        .chars()
        .take(120)
        .collect()
}
