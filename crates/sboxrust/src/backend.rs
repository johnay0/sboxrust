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
    /// The core died on its own: exit code and its last error lines.
    CoreExited(i32, String),
    Traffic(Traffic),
    Latency(u64, Result<u64, String>),
    /// A latency test batch finished (its profile ids).
    LatencyDone(Vec<u64>),
    /// Result of switching the running selector to a profile: `Ok(false)` = not in the running config.
    Switched {
        id: u64,
        result: Result<bool, String>,
    },
    SubUpdated {
        group: u64,
        result: Result<SubResult, String>,
    },
    Connections(Connections),
    /// `Ok(None)`: nothing to install, the core in use is already the newest.
    CoreInstalled(Result<Option<PathBuf>, String>),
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

pub use sbox_core::paths::CoreOrigin;

pub struct ConnectedInfo {
    pub included: Vec<u64>,
    pub selected: u64,
    pub missing_rule_sets: Vec<RuleSetRef>,
    pub fallback_reason: Option<String>,
    /// Problems that didn't stop the connection (e.g. the system proxy could not be set).
    pub warnings: Vec<String>,
}

pub enum ConnectError {
    NeedPrivileges,
    Other(String),
}

pub struct SubResult {
    pub profiles: Vec<Parsed>,
    pub info: Option<SubInfo>,
    pub title: Option<String>,
    /// How often the provider suggests updating, in hours.
    pub update_interval_hours: Option<u32>,
    pub errors: Vec<String>,
}

pub struct Backend {
    tx: Sender<Event>,
    pub rx: Receiver<Event>,
    ctx: egui::Context,
    pub data_dir: PathBuf,
    /// The running session. Only background threads lock it (stopping a core can take seconds).
    session: Arc<Mutex<Option<Session>>>,
    /// The running core's API, set and cleared with the session, for the UI thread: its lock is never held long.
    api: Arc<Mutex<Option<ClashApi>>>,
    traffic_stop: Arc<AtomicBool>,
    pub busy_connecting: bool,
}

/// Takes the session out of its slot, releasing the lock before the caller stops it.
fn take_session(slot: &Mutex<Option<Session>>) -> Option<Session> {
    slot.lock().ok().and_then(|mut g| g.take())
}

fn set_api(api: &Mutex<Option<ClashApi>>, value: Option<ClashApi>) {
    if let Ok(mut g) = api.lock() {
        *g = value;
    }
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
            api: Arc::new(Mutex::new(None)),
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
        self.api.lock().ok()?.clone()
    }

    pub fn connect(&mut self, settings: Settings, store: Store, selected: u64) {
        if self.busy_connecting {
            return;
        }
        self.busy_connecting = true;
        self.stop_traffic();
        let data_dir = self.data_dir.clone();
        let slot = self.session.clone();
        let api_slot = self.api.clone();
        let stop = Arc::new(AtomicBool::new(false));
        self.traffic_stop = stop.clone();
        self.spawn(move |tx| {
            // Replace any running session first.
            set_api(&api_slot, None);
            if let Some(old) = take_session(&slot) {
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
                        warnings: s.warnings.clone(),
                    };
                    let api = s.api.clone();
                    set_api(&api_slot, Some(api.clone()));
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(s);
                    }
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
                        let exited = {
                            let Ok(mut guard) = slot.lock() else { break };
                            let Some(s) = guard.as_mut() else { break };
                            s.exited()
                        };
                        if let Some(code) = exited {
                            set_api(&api_slot, None);
                            let detail = take_session(&slot).map(|s| {
                                let d = s.failure_detail();
                                s.stop();
                                d
                            });
                            let _ = tx.send(Event::CoreExited(code, detail.unwrap_or_default()));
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
        set_api(&self.api, None);
        let slot = self.session.clone();
        self.spawn(move |tx| {
            if let Some(s) = take_session(&slot) {
                s.stop();
            }
            let _ = tx.send(Event::Stopped);
        });
    }

    /// Stops synchronously (app exit), so the system proxy is cleared before the process ends. Also stops a core
    /// whose connection is still being set up, and any latency-test core.
    pub fn shutdown(&mut self) {
        self.stop_traffic();
        set_api(&self.api, None);
        sbox_core::process::stop_all();
        if let Some(s) = take_session(&self.session) {
            s.stop();
        }
    }

    /// Switches profile inside the running config; answers with [`Event::Switched`].
    pub fn switch(&self, id: u64) {
        let slot = self.session.clone();
        self.spawn(move |tx| {
            let result = match slot.lock() {
                Ok(mut g) => match g.as_mut() {
                    Some(s) => s.switch(id).map_err(|e| format!("{e:#}")),
                    None => Ok(false),
                },
                Err(_) => Ok(false),
            };
            let _ = tx.send(Event::Switched { id, result });
        });
    }

    pub fn set_mode(&self, mode: &'static str) {
        if let Some(api) = self.api() {
            self.spawn(move |tx| match api.set_mode(mode) {
                // Connections already open keep their old route otherwise.
                Ok(()) => {
                    let _ = api.close_all_connections();
                }
                Err(e) => {
                    let _ = tx.send(Event::Error(format!("mode: {e:#}")));
                }
            });
        }
    }

    pub fn set_system_proxy(&self, on: bool) {
        let slot = self.session.clone();
        self.spawn(move |tx| {
            let r = match slot.lock() {
                Ok(mut g) => g.as_mut().map(|s| s.set_system_proxy(on)),
                Err(_) => None,
            };
            if let Some(Err(e)) = r {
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
            let ids: Vec<u64> = profiles.iter().map(|p| p.id).collect();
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
            let _ = tx.send(Event::LatencyDone(ids));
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
                        update_interval_hours: f.update_interval_hours,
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

    /// Installs sing-box `version` (`None` = the latest release) into `target`, which replaces the core in use
    /// (see `paths::core_update_target`).
    pub fn install_core(
        &self,
        version: Option<String>,
        target: sbox_core::paths::CoreTarget,
        proxy: Option<String>,
    ) {
        use sbox_core::paths::CoreTarget;
        self.spawn(move |tx| {
            let r = (|| {
                let v = match version {
                    Some(v) => v,
                    None => download::latest_core_version(proxy.as_deref())
                        .or_else(|_| download::latest_core_version(None))?,
                };
                let _ = tx.send(Event::Notice(format!("Downloading sing-box {v}…")));
                let path = match &target {
                    CoreTarget::Dir(dir) => download::install_core(&v, dir, proxy.as_deref())
                        .or_else(|e| match proxy {
                            // Through the proxy failed: try directly once.
                            Some(_) => download::install_core(&v, dir, None),
                            None => Err(e),
                        })?,
                    CoreTarget::Privileged(dir) => {
                        download::install_core_privileged(&v, dir, proxy.as_deref())?
                    }
                };
                Ok(Some(path))
            })();
            let _ = tx.send(Event::CoreInstalled(
                r.map_err(|e: anyhow::Error| format!("{e:#}")),
            ));
        });
    }

    pub fn query_core_version(&self, settings: &Settings) {
        let core = session::locate_core(settings, &self.data_dir);
        let configured = settings.core_path.clone();
        let data_dir = self.data_dir.clone();
        self.spawn(move |tx| {
            let r = core
                .and_then(|path| {
                    let version = sbox_core::process::version(&path)?;
                    let origin = sbox_core::paths::core_origin(&path, &configured, &data_dir);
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
                .map_err(|e| first_line(&format!("{e:#}")));
            let _ = tx.send(Event::AppUpdate(r));
        });
    }

    /// Downloads and verifies the update (through the proxy while connected), then stops the core and installs.
    /// The connection stays up until the download is verified; [`Event::Stopped`] is sent when it is stopped.
    pub fn update_app(&mut self, release: sbox_core::selfupdate::Release, proxy: Option<String>) {
        let slot = self.session.clone();
        let api_slot = self.api.clone();
        let traffic_stop = self.traffic_stop.clone();
        self.spawn(move |tx| {
            let r =
                (|| {
                    let _ = tx.send(Event::Notice(format!(
                        "Downloading sboxrust {}…",
                        release.version
                    )));
                    let bytes = sbox_core::selfupdate::download(&release, proxy.as_deref())
                        .or_else(|e| match proxy {
                            Some(_) => sbox_core::selfupdate::download(&release, None),
                            None => Err(e),
                        })?;
                    // The core's files may be replaced: stop it (this also clears the system proxy).
                    traffic_stop.store(true, Ordering::Relaxed);
                    set_api(&api_slot, None);
                    if let Some(s) = take_session(&slot) {
                        s.stop();
                        let _ = tx.send(Event::Stopped);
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
                .map_err(|e| first_line(&format!("{e:#}")));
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
        let custom = !settings.core_path.trim().is_empty();
        self.spawn(move |tx| {
            let r = core
                .and_then(|c| sbox_core::privilege::grant_core(&c, &managed, custom))
                .map(|_| ())
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Granted(r));
        });
    }
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("failed").to_owned()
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
