use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use sbox_core::api::{Connections, Traffic};
use sbox_core::config::{self, RuleSetRef};
use sbox_core::download;
use sbox_core::model::{DEFAULT_GROUP, Store};
use sbox_core::settings::{Settings, Theme};
use sbox_core::util::{human_bytes, now_secs};

use crate::backend::{Backend, ConnectError, CoreInfo, Event};
use crate::tray::{Tray, TrayCmd, TrayState};
use crate::views;

const MAX_LOG_LINES: usize = 5000;

/// Set by code that closes the window to really exit (e.g. the elevated restart), so the close is not turned
/// into "minimize to tray".
pub static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// How the app was started; decided in `main` before the window exists.
pub struct Startup {
    pub data_dir: PathBuf,
    pub connect: bool,
    pub hidden: bool,
    /// The window can be hidden and shown again (false on native Wayland).
    pub can_hide: bool,
    pub instance: Option<crate::instance::Primary>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Profiles,
    Connections,
    Logs,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Connecting,
    Running,
}

pub enum Dialog {
    Import {
        text: String,
    },
    Subscription {
        id: Option<u64>,
        name: String,
        url: String,
        hours: u32,
    },
    EditProfile {
        id: Option<u64>,
        name: String,
        json: String,
        extra: String,
        error: String,
    },
    ConfirmDelete {
        ids: Vec<u64>,
    },
    ConfirmDeleteGroup {
        id: u64,
    },
    Privileges,
    CloseToTray,
    ConfirmAppUpdate(sbox_core::selfupdate::Release),
    Qr {
        title: String,
        link: String,
        texture: Option<egui::TextureHandle>,
    },
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub until: Instant,
}

/// What a UI interaction asks for; applied after drawing so views only need shared borrows.
pub enum Action {
    Select(u64),
    SetHighlight(HashSet<u64>),
    Activate(u64),
    Test(Vec<u64>),
    Edit(u64),
    CopyLink(u64),
    ShowQr(u64),
    Delete(Vec<u64>),
    SelectGroup(u64),
    UpdateGroup(u64),
    EditGroup(u64),
    DeleteGroup(u64),
    Duplicate(u64),
    MoveTo(Vec<u64>, u64),
}

pub struct App {
    pub backend: Backend,
    pub data_dir: PathBuf,
    pub settings: Settings,
    pub store: Store,
    pub tab: Tab,
    pub group: u64,
    pub highlight: HashSet<u64>,
    pub search: String,
    pub logs: VecDeque<String>,
    pub log_filter: String,
    pub status: Status,
    pub running_included: Vec<u64>,
    pub running_profile: Option<u64>,
    pub connected_at: Option<Instant>,
    pub traffic: Traffic,
    pub total_up: u64,
    pub total_down: u64,
    pub connections: Option<Connections>,
    pub conn_filter: String,
    last_conn_poll: Instant,
    pub testing: HashSet<u64>,
    pub latency_err: std::collections::HashMap<u64, String>,
    pub updating_groups: HashSet<u64>,
    pub core_version: Option<Result<CoreInfo, String>>,
    /// Newest stable sing-box release, from the last check.
    pub latest_core: Option<Result<String, String>>,
    pub checking_latest: bool,
    last_latest_check: Option<Instant>,
    /// Result of the last sboxrust update check: `Ok(None)` = up to date.
    pub app_update: Option<Result<Option<sbox_core::selfupdate::Release>, String>>,
    pub checking_app: bool,
    pub updating_app: bool,
    pub core_busy: bool,
    pub rule_sets_busy: bool,
    rule_set_attempted: bool,
    pub needs_restart: bool,
    pub dialog: Option<Dialog>,
    pub toasts: Vec<Toast>,
    last_auto_update_check: Instant,
    applied_theme: Option<Theme>,
    pending_connect: bool,
    pub sort: SortBy,
    pub countries_edit: Option<String>,
    tray: Option<Tray>,
    /// Kept so the command channel stays open even with no tray and no single-instance listener.
    _cmd_tx: Sender<TrayCmd>,
    cmd_rx: Receiver<TrayCmd>,
    can_hide: bool,
    pub window_hidden: bool,
    quitting: bool,
    /// Started minimized: eframe shows the window after its first frame anyway, so it is hidden again then.
    hide_after_first_frame: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    None,
    Name,
    Latency,
}

impl App {
    pub fn new(cc: &eframe::CreationContext, startup: Startup) -> Self {
        let Startup {
            data_dir,
            connect,
            hidden,
            can_hide,
            instance,
        } = startup;
        crate::fonts::install(&cc.egui_ctx);
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        if let Some(primary) = instance {
            let (tx, ctx) = (cmd_tx.clone(), cc.egui_ctx.clone());
            primary.serve(move || crate::tray::send(&tx, &ctx, TrayCmd::Show));
        }
        let tray = Tray::new(&cc.egui_ctx, cmd_tx.clone());
        let settings = Settings::load(&data_dir);
        let store = match Store::load(&data_dir) {
            Ok(s) => s,
            Err(e) => {
                log::error!("profiles.json: {e:#}");
                let backup = data_dir.join(format!("profiles.broken-{}.json", now_secs()));
                let _ = std::fs::rename(data_dir.join("profiles.json"), &backup);
                Store::load(&data_dir).unwrap_or_default()
            }
        };
        let group = if store.group(settings.last_group).is_some() {
            settings.last_group
        } else {
            DEFAULT_GROUP
        };
        let backend = Backend::new(cc.egui_ctx.clone(), data_dir.clone());
        backend.query_core_version(&settings);
        let mut app = Self {
            backend,
            data_dir,
            settings,
            store,
            tab: Tab::Profiles,
            group,
            highlight: HashSet::new(),
            search: String::new(),
            logs: VecDeque::new(),
            log_filter: String::new(),
            status: Status::Stopped,
            running_included: Vec::new(),
            running_profile: None,
            connected_at: None,
            traffic: Traffic::default(),
            total_up: 0,
            total_down: 0,
            connections: None,
            conn_filter: String::new(),
            last_conn_poll: Instant::now(),
            testing: HashSet::new(),
            latency_err: Default::default(),
            updating_groups: HashSet::new(),
            core_version: None,
            latest_core: None,
            checking_latest: false,
            last_latest_check: None,
            app_update: None,
            checking_app: false,
            updating_app: false,
            core_busy: false,
            rule_sets_busy: false,
            rule_set_attempted: false,
            needs_restart: false,
            dialog: None,
            toasts: Vec::new(),
            last_auto_update_check: Instant::now() - Duration::from_secs(3600),
            applied_theme: None,
            pending_connect: false,
            sort: SortBy::None,
            countries_edit: None,
            tray,
            _cmd_tx: cmd_tx,
            cmd_rx,
            can_hide,
            window_hidden: false,
            quitting: false,
            hide_after_first_frame: false,
        };
        // Start in the tray only when there is a tray to come back from.
        if hidden && app.tray_usable() {
            app.hide_after_first_frame = true;
            cc.egui_ctx.request_repaint();
        }
        if connect || app.settings.connect_on_start {
            app.connect();
        }
        app
    }

    // ---------- window & tray ----------

    /// Closing can hide to the tray: a tray host shows our icon and the window can be shown again.
    pub fn tray_usable(&self) -> bool {
        self.can_hide && self.tray.as_ref().is_some_and(Tray::available)
    }

    pub fn hide_window(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        self.window_hidden = true;
    }

    pub fn show_window(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        self.window_hidden = false;
        ctx.request_repaint();
    }

    pub fn quit(&mut self, ctx: &egui::Context) {
        self.quitting = true;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn handle_commands(&mut self, ctx: &egui::Context) {
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                TrayCmd::Show => self.show_window(ctx),
                TrayCmd::ToggleConnection => self.toggle_connection(),
                TrayCmd::Quit => self.quit(ctx),
            }
        }
        if let Some(t) = self.tray.as_mut() {
            let profile = self
                .running_profile
                .and_then(|id| self.store.profile(id))
                .map(|p| p.name.clone());
            t.update(TrayState {
                connected: self.status == Status::Running,
                busy: self.status == Status::Connecting,
                profile,
            });
        }
    }

    /// The window's X: hide to the tray when possible, otherwise quit.
    fn handle_close(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) {
            return;
        }
        if self.quitting || QUIT_REQUESTED.load(Ordering::Relaxed) {
            return;
        }
        if !self.settings.close_to_tray || !self.tray_usable() {
            self.quitting = true;
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        if self.settings.tray_hint_shown {
            self.hide_window(ctx);
        } else {
            // First time: explain, and let the user pick.
            self.dialog = Some(Dialog::CloseToTray);
        }
    }

    // ---------- sing-box core version ----------

    /// Checks GitHub for newer sing-box and sboxrust releases.
    pub fn check_latest_core(&mut self) {
        self.checking_latest = true;
        self.checking_app = true;
        self.last_latest_check = Some(Instant::now());
        self.backend.check_latest_core(self.mixed_proxy_url());
        self.backend.check_app_update(self.mixed_proxy_url());
    }

    pub fn update_app(&mut self, release: sbox_core::selfupdate::Release) {
        if self.updating_app {
            return;
        }
        self.updating_app = true;
        let proxy = self.mixed_proxy_url();
        self.backend.update_app(release, proxy);
    }

    /// The newer release to offer, if the latest known release is newer than the core in use.
    pub fn core_update(&self) -> Option<&str> {
        let current = self.core_version.as_ref()?.as_ref().ok()?;
        let latest = self.latest_core.as_ref()?.as_ref().ok()?;
        (sbox_core::download::compare_versions(latest, &current.version)
            == std::cmp::Ordering::Greater)
            .then_some(latest.as_str())
    }

    /// Installs sing-box `version` (`None` = the latest release) in place of the core in use; it is used from
    /// the next connection on.
    pub fn install_core(&mut self, version: Option<String>) {
        if self.status != Status::Stopped || self.core_busy {
            return;
        }
        let in_use = self.core_version.as_ref().and_then(|r| r.as_ref().ok());
        let Some(target) = sbox_core::paths::core_update_target(
            in_use.map(|i| i.path.as_path()),
            &self.settings.core_path,
            &self.data_dir,
        ) else {
            self.error("A custom core path is set (Settings → Core); update that core yourself or clear the path");
            return;
        };
        self.core_busy = true;
        self.backend.install_core(version, target, None);
    }

    // ---------- notifications ----------

    pub fn notice(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast {
            text: text.into(),
            error: false,
            until: Instant::now() + Duration::from_secs(4),
        });
    }

    pub fn error(&mut self, text: impl Into<String>) {
        let text = text.into();
        self.push_log(format!("[sboxrust] ERROR {text}"));
        self.toasts.push(Toast {
            text,
            error: true,
            until: Instant::now() + Duration::from_secs(8),
        });
    }

    fn push_log(&mut self, line: String) {
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    // ---------- persistence ----------

    pub fn save_store(&mut self) {
        if let Err(e) = self.store.save() {
            self.error(format!("saving profiles: {e:#}"));
        }
    }

    pub fn save_settings(&mut self) {
        if let Err(e) = self.settings.save(&self.data_dir) {
            self.error(format!("saving settings: {e:#}"));
        }
    }

    /// Called by the settings view after any change.
    pub fn settings_changed(&mut self, needs_restart: bool) {
        self.save_settings();
        self.rule_set_attempted = false;
        if needs_restart && self.status == Status::Running {
            self.needs_restart = true;
        }
    }

    pub fn mixed_proxy_url(&self) -> Option<String> {
        (self.status == Status::Running)
            .then(|| format!("socks5h://127.0.0.1:{}", self.settings.mixed_port))
    }

    // ---------- connection ----------

    pub fn connect(&mut self) {
        let Some(sel) = self
            .store
            .selected
            .filter(|s| self.store.profile(*s).is_some())
        else {
            // Nothing selected: take the highlighted or first profile of the current group.
            let first = self
                .highlight
                .iter()
                .next()
                .copied()
                .or_else(|| self.store.in_group(self.group).next().map(|p| p.id));
            match first {
                Some(id) => {
                    self.store.selected = Some(id);
                    self.save_store();
                    return self.connect();
                }
                None => return self.error("Import or add a profile first"),
            }
        };
        // Rule sets that are not downloaded yet: try directly first, then connect.
        if !self.rule_set_attempted {
            let missing = self.missing_rule_sets();
            if !missing.is_empty() && !self.rule_sets_busy {
                self.rule_set_attempted = true;
                self.rule_sets_busy = true;
                self.pending_connect = true;
                self.status = Status::Connecting;
                self.notice(format!("Downloading {} rule sets…", missing.len()));
                let proxy = self.mixed_proxy_url();
                self.backend
                    .download_rule_sets(&self.settings, missing, proxy, false);
                return;
            }
        }
        self.status = Status::Connecting;
        self.needs_restart = false;
        self.backend
            .connect(self.settings.clone(), self.store.clone(), sel);
    }

    pub fn disconnect(&mut self) {
        self.backend.disconnect();
        self.status = Status::Connecting;
    }

    pub fn toggle_connection(&mut self) {
        match self.status {
            Status::Stopped => self.connect(),
            Status::Running => self.disconnect(),
            Status::Connecting => {}
        }
    }

    fn missing_rule_sets(&self) -> Vec<RuleSetRef> {
        config::wanted_rule_sets(&self.settings)
            .into_iter()
            .filter(|r| !download::rule_set_path(&self.data_dir, r).exists())
            .collect()
    }

    /// Makes `id` the active profile, switching live when possible.
    pub fn activate(&mut self, id: u64) {
        self.store.selected = Some(id);
        self.save_store();
        match self.status {
            Status::Running => {
                if self.backend.switch(id) {
                    self.running_profile = Some(id);
                    let name = self
                        .store
                        .profile(id)
                        .map(|p| p.name.clone())
                        .unwrap_or_default();
                    self.notice(format!("Switched to {name}"));
                } else {
                    self.connect();
                }
            }
            Status::Stopped => self.connect(),
            Status::Connecting => {}
        }
    }

    pub fn test_profiles(&mut self, ids: Vec<u64>) {
        let ids: Vec<u64> = ids
            .into_iter()
            .filter(|i| !self.testing.contains(i))
            .collect();
        if ids.is_empty() {
            return;
        }
        let profiles = ids
            .iter()
            .filter_map(|i| self.store.profile(*i).cloned())
            .collect();
        for i in &ids {
            self.testing.insert(*i);
            self.latency_err.remove(i);
        }
        let running = if self.status == Status::Running {
            self.running_included.clone()
        } else {
            Vec::new()
        };
        self.backend.test_latency(&self.settings, profiles, running);
    }

    pub fn update_group(&mut self, id: u64) {
        let Some(g) = self.store.group(id) else {
            return;
        };
        if g.url.is_empty() || self.updating_groups.contains(&id) {
            return;
        }
        let proxy = if self.settings.sub_via_proxy {
            self.mixed_proxy_url()
        } else {
            None
        };
        self.updating_groups.insert(id);
        self.backend.update_subscription(
            id,
            g.url.clone(),
            self.settings.subscription_user_agent.clone(),
            proxy,
        );
    }

    pub fn import_text(&mut self, text: &str) -> bool {
        let r = sbox_core::sub::parse_text(text);
        for e in &r.errors {
            self.push_log(format!("[sboxrust] import skipped: {e}"));
        }
        if r.profiles.is_empty() {
            let why = r
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "nothing recognised".into());
            self.error(format!("Nothing imported: {why}"));
            return false;
        }
        // Importing into a subscription group would be undone by its next update.
        let group = match self.store.group(self.group) {
            Some(g) if g.url.is_empty() => g.id,
            _ => DEFAULT_GROUP,
        };
        let n = r.profiles.len();
        let ids = self.store.add_profiles(group, r.profiles);
        self.group = group;
        self.save_store();
        let skipped = if r.errors.is_empty() {
            String::new()
        } else {
            format!(", {} skipped (see Logs)", r.errors.len())
        };
        self.notice(format!("Imported {n} profile(s){skipped}"));
        self.highlight = ids.into_iter().collect();
        true
    }

    pub fn import_clipboard(&mut self) {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(text) => {
                let t = text.trim();
                if is_subscription_url(t) {
                    // A bare URL is a subscription.
                    self.dialog = Some(Dialog::Subscription {
                        id: None,
                        name: String::new(),
                        url: t.to_owned(),
                        hours: 12,
                    });
                } else {
                    self.import_text(&text);
                }
            }
            Err(e) => self.error(format!("clipboard: {e}")),
        }
    }

    pub fn profile_name(&self, tag: &str) -> String {
        match config::tag_profile_id(tag).and_then(|id| self.store.profile(id)) {
            Some(p) => p.name.clone(),
            None => tag.to_owned(),
        }
    }

    // ---------- events ----------

    fn handle_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.backend.rx.try_recv() {
            match ev {
                Event::Log(l) => self.push_log(l),
                Event::Connected(r) => {
                    self.backend.busy_connecting = false;
                    match r {
                        Ok(info) => {
                            self.status = Status::Running;
                            self.running_included = info.included;
                            self.running_profile = Some(info.selected);
                            self.connected_at = Some(Instant::now());
                            self.total_up = 0;
                            self.total_down = 0;
                            let name = self
                                .store
                                .profile(info.selected)
                                .map(|p| p.name.clone())
                                .unwrap_or_default();
                            self.notice(format!("Connected: {name}"));
                            if let Some(reason) = info.fallback_reason {
                                self.error(format!("Some profiles in this group are invalid for sing-box; running the selected one alone. {reason}"));
                            }
                            if !info.missing_rule_sets.is_empty() && !self.rule_sets_busy {
                                // Direct download failed earlier; retry through the proxy, then reconnect.
                                self.rule_sets_busy = true;
                                let proxy = self.mixed_proxy_url();
                                self.backend.download_rule_sets(
                                    &self.settings,
                                    info.missing_rule_sets,
                                    proxy,
                                    true,
                                );
                            }
                        }
                        Err(ConnectError::NeedPrivileges) => {
                            self.status = Status::Stopped;
                            self.dialog = Some(Dialog::Privileges);
                        }
                        Err(ConnectError::Other(e)) => {
                            self.status = Status::Stopped;
                            self.error(format!("Connect failed: {e}"));
                        }
                    }
                }
                Event::Stopped => {
                    self.status = Status::Stopped;
                    self.running_included.clear();
                    self.running_profile = None;
                    self.connected_at = None;
                    self.traffic = Traffic::default();
                    self.connections = None;
                    self.needs_restart = false;
                }
                Event::CoreExited(code) => {
                    self.status = Status::Stopped;
                    self.running_profile = None;
                    self.connected_at = None;
                    self.traffic = Traffic::default();
                    self.error(format!(
                        "sing-box exited unexpectedly (code {code}); see Logs"
                    ));
                }
                Event::Traffic(t) => {
                    self.traffic = t;
                    self.total_up += t.up;
                    self.total_down += t.down;
                }
                Event::Latency(id, r) => {
                    self.testing.remove(&id);
                    if let Some(p) = self.store.profile_mut(id) {
                        p.latency = Some(match &r {
                            Ok(ms) => *ms as i64,
                            Err(_) => -1,
                        });
                    }
                    if let Err(e) = r {
                        self.latency_err.insert(id, e);
                    }
                }
                Event::LatencyDone => {
                    self.testing.clear();
                    self.save_store();
                }
                Event::SubUpdated { group, result } => {
                    self.updating_groups.remove(&group);
                    match result {
                        Ok(r) => {
                            let n = r.profiles.len();
                            for e in &r.errors {
                                self.push_log(format!("[sboxrust] subscription skipped: {e}"));
                            }
                            if n == 0 {
                                self.error(format!(
                                    "Subscription returned no usable profiles ({} skipped)",
                                    r.errors.len()
                                ));
                                continue;
                            }
                            self.store.replace_group_profiles(group, r.profiles);
                            if let Some(g) = self.store.group_mut(group) {
                                g.info = r.info;
                                g.updated_at = now_secs();
                                if let Some(t) = r.title
                                    && (g.name.is_empty() || g.name == "Subscription")
                                {
                                    g.name = t;
                                }
                            }
                            self.save_store();
                            self.notice(format!("Subscription updated: {n} profiles"));
                        }
                        Err(e) => self.error(format!("Subscription update failed: {e}")),
                    }
                }
                Event::Connections(c) => self.connections = Some(c),
                Event::CoreInstalled(r) => {
                    self.core_busy = false;
                    match r {
                        Ok(Some(p)) => {
                            self.notice(format!("sing-box installed: {}", p.display()));
                            self.backend.query_core_version(&self.settings);
                        }
                        Ok(None) => {}
                        Err(e) => self.error(format!("Core download failed: {e}")),
                    }
                }
                Event::CoreVersion(r) => self.core_version = Some(r),
                Event::LatestCore(r) => {
                    self.checking_latest = false;
                    self.latest_core = Some(r);
                }
                Event::AppUpdate(r) => {
                    self.checking_app = false;
                    self.app_update = Some(r);
                }
                Event::AppUpdated(r) => {
                    self.updating_app = false;
                    match r {
                        Ok(relaunch) => {
                            // Start the new version (it waits for this one to exit), reconnecting if we were.
                            let mut args = vec!["--wait-previous"];
                            if self.status == Status::Running {
                                args.push("--connect");
                            }
                            match relaunch.spawn(&args) {
                                Ok(()) => self.quit(ctx),
                                Err(e) => self.error(format!(
                                    "Updated, but restarting failed: {e:#}. Start sboxrust again."
                                )),
                            }
                        }
                        Err(e) => {
                            self.status = Status::Stopped;
                            self.error(format!("Update failed: {e}"));
                        }
                    }
                }
                Event::RuleSetsDownloaded { errors, reconnect } => {
                    self.rule_sets_busy = false;
                    for e in &errors {
                        self.push_log(format!("[sboxrust] rule set: {e}"));
                    }
                    if !errors.is_empty() {
                        self.error(format!(
                            "{} rule set(s) could not be downloaded (see Logs)",
                            errors.len()
                        ));
                    } else {
                        self.notice("Rule sets updated");
                    }
                    if self.pending_connect {
                        self.pending_connect = false;
                        self.connect();
                    } else if reconnect && errors.is_empty() && self.status == Status::Running {
                        self.connect();
                    }
                }
                Event::Granted(r) => match r {
                    Ok(()) => {
                        self.notice("Privileges granted");
                        self.backend.query_core_version(&self.settings);
                        self.connect();
                    }
                    Err(e) => self.error(e),
                },
                Event::Notice(n) => self.notice(n),
                Event::Error(e) => self.error(e),
            }
        }
        // Clean up finished latency marks when nothing is pending.
        let _ = ctx;
    }

    fn periodic(&mut self, ctx: &egui::Context) {
        if self.status == Status::Running {
            ctx.request_repaint_after(Duration::from_secs(1));
            if self.tab == Tab::Connections
                && self.last_conn_poll.elapsed() > Duration::from_secs(1)
            {
                self.last_conn_poll = Instant::now();
                self.backend.poll_connections();
            }
        }
        if self.settings.check_updates
            && !self.checking_latest
            && self
                .last_latest_check
                .is_none_or(|t| t.elapsed() > Duration::from_secs(24 * 3600))
        {
            self.check_latest_core();
        }
        if self.last_auto_update_check.elapsed() > Duration::from_secs(60) {
            self.last_auto_update_check = Instant::now();
            let now = now_secs();
            let due: Vec<u64> = self
                .store
                .groups
                .iter()
                .filter(|g| !g.url.is_empty() && g.auto_update_hours > 0)
                .filter(|g| g.updated_at + u64::from(g.auto_update_hours) * 3600 <= now)
                .map(|g| g.id)
                .collect();
            for id in due {
                self.update_group(id);
            }
        }
        self.toasts.retain(|t| t.until > Instant::now());
        if !self.toasts.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if self.applied_theme == Some(self.settings.theme) {
            return;
        }
        self.applied_theme = Some(self.settings.theme);
        ctx.set_theme(match self.settings.theme {
            Theme::System => egui::ThemePreference::System,
            Theme::Dark => egui::ThemePreference::Dark,
            Theme::Light => egui::ThemePreference::Light,
        });
    }

    pub fn apply_actions(&mut self, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Select(id) => {
                    self.highlight.clear();
                    self.highlight.insert(id);
                }
                Action::SetHighlight(set) => self.highlight = set,
                Action::Activate(id) => self.activate(id),
                Action::Test(ids) => self.test_profiles(ids),
                Action::Edit(id) => {
                    if let Some(p) = self.store.profile(id) {
                        self.dialog = Some(Dialog::EditProfile {
                            id: Some(id),
                            name: p.name.clone(),
                            json: serde_json::to_string_pretty(&p.outbound).unwrap_or_default(),
                            extra: if p.extra.is_empty() {
                                String::new()
                            } else {
                                serde_json::to_string_pretty(&p.extra).unwrap_or_default()
                            },
                            error: String::new(),
                        });
                    }
                }
                Action::CopyLink(id) => match self.store.profile(id).and_then(|p| p.share_link()) {
                    Some(l) => {
                        self.backend_ctx_copy(l);
                        self.notice("Share link copied");
                    }
                    None => self
                        .error("This protocol has no share link format; use Edit to copy its JSON"),
                },
                Action::ShowQr(id) => {
                    if let Some(p) = self.store.profile(id)
                        && let Some(l) = p.share_link()
                    {
                        self.dialog = Some(Dialog::Qr {
                            title: p.name.clone(),
                            link: l,
                            texture: None,
                        });
                    } else {
                        self.error("This protocol has no share link format");
                    }
                }
                Action::Delete(ids) => self.dialog = Some(Dialog::ConfirmDelete { ids }),
                Action::SelectGroup(id) => {
                    self.group = id;
                    self.highlight.clear();
                    self.settings.last_group = id;
                    self.save_settings();
                }
                Action::UpdateGroup(id) => self.update_group(id),
                Action::EditGroup(id) => {
                    if let Some(g) = self.store.group(id) {
                        self.dialog = Some(Dialog::Subscription {
                            id: Some(id),
                            name: g.name.clone(),
                            url: g.url.clone(),
                            hours: g.auto_update_hours,
                        });
                    }
                }
                Action::DeleteGroup(id) => self.dialog = Some(Dialog::ConfirmDeleteGroup { id }),
                Action::Duplicate(id) => {
                    if let Some(p) = self.store.profile(id).cloned() {
                        let group = if self.store.group(p.group).is_some_and(|g| g.url.is_empty()) {
                            p.group
                        } else {
                            DEFAULT_GROUP
                        };
                        self.store.add_profiles(
                            group,
                            vec![sbox_core::link::Parsed {
                                name: format!("{} (copy)", p.name),
                                outbound: p.outbound,
                                extra: p.extra,
                            }],
                        );
                        self.save_store();
                    }
                }
                Action::MoveTo(ids, group) => {
                    for id in ids {
                        if let Some(p) = self.store.profile_mut(id) {
                            p.group = group;
                        }
                    }
                    self.save_store();
                }
            }
        }
    }

    fn backend_ctx_copy(&self, text: String) {
        if let Ok(mut c) = arboard::Clipboard::new() {
            let _ = c.set_text(text);
        }
    }

    // ---------- layout ----------

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let (label, color) = match self.status {
                Status::Stopped => ("Connect", Color32::from_rgb(46, 125, 50)),
                Status::Connecting => ("Working…", Color32::from_rgb(120, 120, 120)),
                Status::Running => ("Disconnect", Color32::from_rgb(198, 40, 40)),
            };
            let btn = egui::Button::new(RichText::new(label).size(16.0).color(Color32::WHITE))
                .fill(color)
                .min_size(egui::vec2(140.0, 34.0));
            if ui
                .add_enabled(self.status != Status::Connecting, btn)
                .on_hover_text("Ctrl+Enter")
                .clicked()
            {
                self.toggle_connection();
            }
            ui.add_space(8.0);
            ui.vertical(|ui| {
                match (
                    self.status,
                    self.running_profile.and_then(|id| self.store.profile(id)),
                ) {
                    (Status::Running, Some(p)) => {
                        ui.label(
                            RichText::new(format!("● {}", p.name))
                                .strong()
                                .color(Color32::from_rgb(76, 175, 80)),
                        );
                        let up = self
                            .connected_at
                            .map(|t| fmt_duration(t.elapsed()))
                            .unwrap_or_default();
                        ui.weak(format!(
                            "↑ {}/s  ↓ {}/s   total ↑ {} ↓ {}   {up}",
                            human_bytes(self.traffic.up),
                            human_bytes(self.traffic.down),
                            human_bytes(self.total_up),
                            human_bytes(self.total_down)
                        ));
                    }
                    (Status::Connecting, _) => {
                        ui.label("Working…");
                    }
                    _ => {
                        let sel = self
                            .store
                            .selected
                            .and_then(|id| self.store.profile(id))
                            .map(|p| p.name.as_str());
                        ui.label(RichText::new("Disconnected").strong());
                        ui.weak(match sel {
                            Some(n) => format!("Selected: {n}"),
                            None => "No profile selected".into(),
                        });
                    }
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let mut tun = self.settings.tun;
                if ui
                    .toggle_value(&mut tun, "TUN")
                    .on_hover_text(
                        "Route all system traffic through sing-box (needs elevated privileges)",
                    )
                    .changed()
                {
                    self.settings.tun = tun;
                    self.save_settings();
                    if self.status == Status::Running {
                        self.connect();
                    }
                }
                let mut sp = self.settings.system_proxy;
                if ui
                    .toggle_value(&mut sp, "System proxy")
                    .on_hover_text(format!(
                        "Point the OS proxy settings at 127.0.0.1:{}",
                        self.settings.mixed_port
                    ))
                    .changed()
                {
                    self.settings.system_proxy = sp;
                    self.save_settings();
                    if self.status == Status::Running {
                        self.backend.set_system_proxy(sp);
                    }
                }
                ui.separator();
                let before = self.settings.mode;
                egui::ComboBox::from_id_salt("mode")
                    .selected_text(self.settings.mode.clash_name())
                    .width(80.0)
                    .show_ui(ui, |ui| {
                        for m in sbox_core::settings::RouteMode::ALL {
                            ui.selectable_value(&mut self.settings.mode, m, m.clash_name());
                        }
                    });
                ui.label("Mode");
                if before != self.settings.mode {
                    self.save_settings();
                    self.backend.set_mode(self.settings.mode.clash_name());
                }
            });
        });
        if self.needs_restart {
            ui.horizontal(|ui| {
                ui.colored_label(
                    Color32::from_rgb(230, 160, 0),
                    "Settings changed — reconnect to apply.",
                );
                if ui.small_button("Reconnect now").clicked() {
                    self.connect();
                }
            });
        }
        ui.add_space(4.0);
    }

    fn tabs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            for (t, label) in [
                (Tab::Profiles, "Profiles"),
                (Tab::Connections, "Connections"),
                (Tab::Logs, "Logs"),
                (Tab::Settings, "Settings"),
            ] {
                if ui.selectable_label(self.tab == t, label).clicked() {
                    self.tab = t;
                    if t == Tab::Connections {
                        self.backend.poll_connections();
                    }
                }
            }
        });
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let (connect, paste) = ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(egui::Key::Enter),
                i.events.iter().any(|e| matches!(e, egui::Event::Paste(_))),
            )
        });
        if connect {
            self.toggle_connection();
        }
        // Ctrl+V outside a text field imports from the clipboard.
        if paste
            && self.dialog.is_none()
            && self.tab == Tab::Profiles
            && !ctx.egui_wants_keyboard_input()
        {
            ctx.input(|i| {
                for e in &i.events {
                    if let egui::Event::Paste(t) = e {
                        return Some(t.clone());
                    }
                }
                None
            })
            .map(|t| self.import_text(&t));
        }
    }

    fn toasts(&self, ctx: &egui::Context) {
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::unique("toasts"))
            .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-12.0, -12.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for t in self.toasts.iter().rev().take(4) {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_max_width(380.0);
                        let c = if t.error {
                            Color32::from_rgb(229, 115, 115)
                        } else {
                            ui.visuals().text_color()
                        };
                        ui.label(RichText::new(&t.text).color(c));
                    });
                    ui.add_space(4.0);
                }
            });
    }
}

/// A single http(s) URL with a path and no credentials: a subscription, not an HTTP proxy link.
pub fn is_subscription_url(t: &str) -> bool {
    let Some(rest) = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
    else {
        return false;
    };
    !t.contains(char::is_whitespace)
        && !rest.split('/').next().unwrap_or("").contains('@')
        && rest
            .split_once('/')
            .is_some_and(|(_, path)| !path.is_empty())
}

pub fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

impl eframe::App for App {
    /// Runs before every frame and, while the window is hidden in the tray, whenever something requests a
    /// repaint: backend events, tray clicks and the single-instance "show" all arrive here.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_events(ctx);
        self.periodic(ctx);
        self.handle_commands(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.apply_theme(&ctx);
        if self.hide_after_first_frame && ctx.cumulative_frame_nr() >= 1 {
            self.hide_after_first_frame = false;
            self.hide_window(&ctx);
        }
        self.handle_close(&ctx);
        self.shortcuts(&ctx);

        egui::Panel::top("top").show(ui, |ui| {
            self.top_bar(ui);
        });
        egui::Panel::bottom("statusbar").show(ui, |ui| {
            views::statusbar::show(self, ui);
        });
        egui::Panel::left("groups")
            .resizable(true)
            .default_size(190.0)
            .min_size(140.0)
            .show(ui, |ui| {
                let actions = views::groups::show(self, ui);
                self.apply_actions(actions);
            });
        egui::CentralPanel::default_margins().show(ui, |ui| {
            self.tabs(ui);
            ui.separator();
            match self.tab {
                Tab::Profiles => {
                    let actions = views::profiles::show(self, ui);
                    self.apply_actions(actions);
                }
                Tab::Connections => views::connections::show(self, ui),
                Tab::Logs => views::logs::show(self, ui),
                Tab::Settings => views::settings::show(self, ui),
            }
        });
        views::dialogs::show(self, &ctx);
        self.toasts(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.backend.shutdown();
        let _ = self.store.save();
        let _ = self.settings.save(&self.data_dir);
    }
}
