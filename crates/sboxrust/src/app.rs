use std::collections::{HashMap, HashSet, VecDeque};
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
    pub settings: Settings,
    /// Shown as errors once the window is up (e.g. settings that could not be read).
    pub errors: Vec<String>,
    /// Shown as notices (e.g. what was cleaned up after an earlier crash).
    pub notices: Vec<String>,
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
        /// Empty: the User-Agent from Settings.
        user_agent: String,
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
    /// Adds or removes one profile from the selection (Ctrl-click).
    Toggle(u64),
    /// Adds one profile to the selection (Shift+↑/↓).
    Extend(u64),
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
    /// Where a Shift-click range starts: the last row clicked or moved to with the keyboard.
    pub select_anchor: Option<u64>,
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
    /// `None` until the first check (an `Instant` can't be put an hour back on Windows shortly after boot).
    last_auto_update_check: Option<Instant>,
    /// Subscriptions whose last automatic update failed: when to try again, and how many failures in a row.
    sub_retry: HashMap<u64, (Instant, u32)>,
    /// The privileges dialog's "Grant and connect" was used: connect once granted.
    pub connect_after_grant: bool,
    /// The connection was up when the app update started: the new version reconnects.
    update_was_running: bool,
    /// The settings the connection in progress was started with, to apply what changed meanwhile.
    connect_snapshot: Option<Settings>,
    /// Settings were edited and not saved yet (saved shortly after the last change, not on every keystroke).
    settings_dirty: Option<Instant>,
    /// The custom core path whose version was last asked for.
    queried_core_path: String,
    /// Why the last connection attempt failed, shown until dismissed or connected.
    pub last_connect_error: Option<String>,
    /// Something needs the user (a dialog, a failed connect) while the window is in the tray: show it.
    reveal: bool,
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
            settings,
            errors,
            notices,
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
        // SIGTERM, SIGINT and SIGHUP (logout, `kill`, closing the terminal) quit like the tray's Quit, so the
        // core is stopped and the system proxy cleared.
        {
            let (tx, ctx) = (cmd_tx.clone(), cc.egui_ctx.clone());
            let _ = ctrlc::set_handler(move || crate::tray::send(&tx, &ctx, TrayCmd::Quit));
        }
        let tray = Tray::new(&cc.egui_ctx, cmd_tx.clone());
        let mut errors = errors;
        let store = match Store::load(&data_dir) {
            Ok(s) => s,
            Err(e) => {
                let backup = data_dir.join(format!("profiles.broken-{}.json", now_secs()));
                let moved = std::fs::rename(data_dir.join("profiles.json"), &backup).is_ok();
                errors.push(format!(
                    "profiles.json could not be read ({e:#}), so the profile list starts empty{}",
                    if moved {
                        format!("; the file was moved to {}", backup.display())
                    } else {
                        String::new()
                    }
                ));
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
        let queried_core_path = settings.core_path.clone();
        // The profile list's sort order and the tab are remembered by eframe, next to the window size.
        let stored = |key: &str| cc.storage.and_then(|s| s.get_string(key));
        let sort = match stored("sort").as_deref() {
            Some("name") => SortBy::Name,
            Some("latency") => SortBy::Latency,
            _ => SortBy::None,
        };
        let tab = match stored("tab").as_deref() {
            Some("connections") => Tab::Connections,
            Some("logs") => Tab::Logs,
            Some("settings") => Tab::Settings,
            _ => Tab::Profiles,
        };
        let mut app = Self {
            backend,
            data_dir,
            settings,
            store,
            tab,
            group,
            highlight: HashSet::new(),
            select_anchor: None,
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
            last_auto_update_check: None,
            sub_retry: HashMap::new(),
            connect_after_grant: false,
            update_was_running: false,
            connect_snapshot: None,
            settings_dirty: None,
            queried_core_path,
            last_connect_error: None,
            reveal: false,
            applied_theme: None,
            pending_connect: false,
            sort,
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
        for n in notices {
            app.push_log(format!("[sboxrust] {n}"));
            app.notice(n);
        }
        for e in errors {
            app.error(e);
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
        self.update_was_running = self.status == Status::Running;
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
        // Not connected (checked above), so there is no proxy to go through.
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

    pub fn push_log(&mut self, line: String) {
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

    /// Called by the settings view after any change. The file is written a moment after the last change.
    pub fn settings_changed(&mut self, needs_restart: bool) {
        self.settings_dirty = Some(Instant::now());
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
        let sel = match self
            .store
            .selected
            .filter(|s| self.store.profile(*s).is_some())
        {
            Some(sel) => sel,
            None => {
                // Nothing selected: take a highlighted profile (that still exists) or the group's first.
                let first = self
                    .store
                    .in_group(self.group)
                    .find(|p| self.highlight.contains(&p.id))
                    .or_else(|| self.store.in_group(self.group).next())
                    .map(|p| p.id);
                let Some(id) = first else {
                    self.error("Import or add a profile first");
                    if self.window_hidden {
                        self.reveal = true;
                    }
                    return;
                };
                self.store.selected = Some(id);
                self.save_store();
                id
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
        self.connect_snapshot = Some(self.settings.clone());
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
            // Answered by `Event::Switched`.
            Status::Running => self.backend.switch(id),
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
        let user_agent = if g.user_agent.trim().is_empty() {
            self.settings.subscription_user_agent.clone()
        } else {
            g.user_agent.trim().to_owned()
        };
        self.updating_groups.insert(id);
        self.backend
            .update_subscription(id, g.url.clone(), user_agent, proxy);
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
        let (fresh, duplicates) = self.store.without_duplicates(group, r.profiles);
        let n = fresh.len();
        let ids = self.store.add_profiles(group, fresh);
        self.group = group;
        self.save_store();
        let mut extra = String::new();
        if duplicates > 0 {
            extra += &format!(", {duplicates} already there");
        }
        if !r.errors.is_empty() {
            extra += &format!(", {} skipped (see Logs)", r.errors.len());
        }
        self.notice(format!("Imported {n} profile(s){extra}"));
        self.highlight = ids.into_iter().collect();
        true
    }

    /// Pasted or clipboard text: a lone subscription URL opens the subscription dialog, anything else is imported.
    pub fn import_pasted(&mut self, text: &str) {
        let t = text.trim();
        if is_subscription_url(t) {
            self.dialog = Some(Dialog::Subscription {
                id: None,
                name: String::new(),
                url: t.to_owned(),
                hours: DEFAULT_SUB_HOURS,
                user_agent: String::new(),
            });
        } else {
            self.import_text(text);
        }
    }

    pub fn import_clipboard(&mut self) {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(text) => self.import_pasted(&text),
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
                            self.last_connect_error = None;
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
                            for w in info.warnings {
                                self.error(w);
                            }
                            self.apply_changes_made_while_connecting();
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
                            self.connect_snapshot = None;
                            self.dialog = Some(Dialog::Privileges);
                            self.reveal = true;
                        }
                        Err(ConnectError::Other(e)) => {
                            self.status = Status::Stopped;
                            self.connect_snapshot = None;
                            let first = e.lines().next().unwrap_or_default().to_owned();
                            self.push_log(format!("[sboxrust] ERROR Connect failed: {e}"));
                            self.toasts.push(Toast {
                                text: format!("Connect failed: {first}"),
                                error: true,
                                until: Instant::now() + Duration::from_secs(8),
                            });
                            self.last_connect_error = Some(e);
                            self.reveal = true;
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
                Event::CoreExited(code, detail) => {
                    self.status = Status::Stopped;
                    self.running_included.clear();
                    self.running_profile = None;
                    self.connected_at = None;
                    self.traffic = Traffic::default();
                    self.connections = None;
                    self.error(format!(
                        "sing-box exited unexpectedly (code {code}); see Logs"
                    ));
                    if !detail.is_empty() {
                        self.last_connect_error =
                            Some(format!("sing-box exited with code {code}:\n{detail}"));
                    }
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
                Event::LatencyDone(ids) => {
                    for id in ids {
                        self.testing.remove(&id);
                    }
                    self.save_store();
                }
                Event::Switched { id, result } => match result {
                    Ok(true) => {
                        self.running_profile = Some(id);
                        let name = self
                            .store
                            .profile(id)
                            .map(|p| p.name.clone())
                            .unwrap_or_default();
                        self.notice(format!("Switched to {name}"));
                    }
                    // Not in the running config: restart with it (if it is still the one wanted).
                    Ok(false) => {
                        if self.status == Status::Running && self.store.selected == Some(id) {
                            self.connect();
                        }
                    }
                    Err(e) => self.error(format!("switch failed: {e}")),
                },
                Event::SubUpdated { group, result } => {
                    self.updating_groups.remove(&group);
                    // Deleted while it was downloading.
                    if self.store.group(group).is_none() {
                        self.sub_retry.remove(&group);
                        continue;
                    }
                    match result {
                        Ok(r) => {
                            let n = r.profiles.len();
                            for e in &r.errors {
                                self.push_log(format!("[sboxrust] subscription skipped: {e}"));
                            }
                            if n == 0 {
                                let why = r
                                    .errors
                                    .first()
                                    .map(|e| format!(": {e}"))
                                    .unwrap_or_default();
                                self.error(format!(
                                    "Subscription returned no usable profiles ({} skipped){why}",
                                    r.errors.len()
                                ));
                                self.subscription_failed(group);
                                continue;
                            }
                            self.sub_retry.remove(&group);
                            self.store.replace_group_profiles(group, r.profiles);
                            if let Some(g) = self.store.group_mut(group) {
                                g.info = r.info;
                                // The provider's suggested interval, on the first update of a group that still
                                // has the default one.
                                if g.updated_at == 0
                                    && g.auto_update_hours == DEFAULT_SUB_HOURS
                                    && let Some(h) = r.update_interval_hours.filter(|h| *h > 0)
                                {
                                    g.auto_update_hours = h.min(24 * 7);
                                }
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
                        Err(e) => {
                            self.error(format!("Subscription update failed: {e}"));
                            self.subscription_failed(group);
                        }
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
                            // Start the new version (it waits for this one to exit) on the same data folder,
                            // reconnecting if we were connected.
                            let data_dir = self.data_dir.to_string_lossy().into_owned();
                            let mut args = vec!["--wait-previous", "--data-dir", data_dir.as_str()];
                            if self.update_was_running {
                                args.push("--connect");
                            }
                            match relaunch.spawn(&args) {
                                Ok(()) => self.quit(ctx),
                                Err(e) => self.error(format!(
                                    "Updated, but restarting failed: {e:#}. Start sboxrust again."
                                )),
                            }
                        }
                        // The connection is only stopped once the download is verified (`Event::Stopped`).
                        Err(e) => self.error(format!("Update failed: {e}")),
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
                        if std::mem::take(&mut self.connect_after_grant)
                            && self.status == Status::Stopped
                        {
                            self.connect();
                        }
                    }
                    Err(e) => {
                        self.connect_after_grant = false;
                        self.error(e);
                    }
                },
                Event::Notice(n) => self.notice(n),
                Event::Error(e) => self.error(e),
            }
        }
        // Clean up finished latency marks when nothing is pending.
        let _ = ctx;
    }

    /// A subscription's automatic update failed: wait before trying again, longer after each failure in a row
    /// (5 minutes, then 10, 20…, at most the group's own interval or a day).
    fn subscription_failed(&mut self, group: u64) {
        let failures = self.sub_retry.get(&group).map_or(0, |(_, n)| *n) + 1;
        let cap = u64::from(
            self.store
                .group(group)
                .map_or(24, |g| g.auto_update_hours.clamp(1, 24)),
        ) * 3600;
        let wait = (300u64 << (failures - 1).min(10)).min(cap);
        self.sub_retry.insert(
            group,
            (Instant::now() + Duration::from_secs(wait), failures),
        );
    }

    /// Settings changed while the connection was being set up are applied now that it is up.
    fn apply_changes_made_while_connecting(&mut self) {
        let Some(snap) = self.connect_snapshot.take() else {
            return;
        };
        if snap.tun != self.settings.tun {
            self.connect();
            return;
        }
        if snap.system_proxy != self.settings.system_proxy {
            self.backend.set_system_proxy(self.settings.system_proxy);
        }
        if snap.mode != self.settings.mode {
            self.backend.set_mode(self.settings.mode.clash_name());
        }
        if views::settings::needs_restart(&snap, &self.settings) {
            self.needs_restart = true;
        }
    }

    /// Writes edited settings once the user paused (not on every keystroke or drag step).
    fn flush_settings(&mut self, ctx: &egui::Context, force: bool) {
        let Some(t) = self.settings_dirty else {
            return;
        };
        let idle =
            t.elapsed() >= Duration::from_millis(700) && !ctx.input(|i| i.pointer.any_down());
        if !(force || idle) {
            ctx.request_repaint_after(Duration::from_millis(300));
            return;
        }
        self.settings_dirty = None;
        self.save_settings();
        if self.settings.core_path != self.queried_core_path {
            self.queried_core_path = self.settings.core_path.clone();
            self.backend.query_core_version(&self.settings);
        }
    }

    /// Keeps the selection to profiles that exist and are shown in the current group.
    fn prune_highlight(&mut self) {
        if self.highlight.is_empty() {
            return;
        }
        // Only rows on screen stay selected, so Delete never removes a profile hidden by the group or filter.
        let group = self.group;
        let store = &self.store;
        let q = self.search.to_lowercase();
        self.highlight.retain(|id| {
            store
                .profile(*id)
                .is_some_and(|p| p.group == group && crate::views::profiles::matches_filter(p, &q))
        });
    }

    fn periodic(&mut self, ctx: &egui::Context) {
        if self.status == Status::Running {
            ctx.request_repaint_after(Duration::from_secs(1));
            if self.tab == Tab::Connections
                && !self.window_hidden
                && self.last_conn_poll.elapsed() > Duration::from_secs(1)
            {
                self.last_conn_poll = Instant::now();
                self.backend.poll_connections();
            }
        }
        self.flush_settings(ctx, false);
        if self.settings.check_updates
            && !self.checking_latest
            && self
                .last_latest_check
                .is_none_or(|t| t.elapsed() > Duration::from_secs(24 * 3600))
        {
            self.check_latest_core();
        }
        if self
            .last_auto_update_check
            .is_none_or(|t| t.elapsed() > Duration::from_secs(60))
        {
            self.last_auto_update_check = Some(Instant::now());
            let now = now_secs();
            let now_i = Instant::now();
            let due: Vec<u64> = self
                .store
                .groups
                .iter()
                .filter(|g| !g.url.is_empty() && g.auto_update_hours > 0)
                .filter(|g| g.updated_at + u64::from(g.auto_update_hours) * 3600 <= now)
                .filter(|g| self.sub_retry.get(&g.id).is_none_or(|(at, _)| *at <= now_i))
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
                    self.select_anchor = Some(id);
                }
                Action::SetHighlight(set) => self.highlight = set,
                Action::Toggle(id) => {
                    if !self.highlight.remove(&id) {
                        self.highlight.insert(id);
                    }
                    self.select_anchor = Some(id);
                }
                Action::Extend(id) => {
                    self.highlight.insert(id);
                    self.select_anchor = Some(id);
                }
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
                            user_agent: g.user_agent.clone(),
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
                    self.highlight.clear();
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
                    (Status::Running, None) => {
                        ui.label(
                            RichText::new("● Connected")
                                .strong()
                                .color(Color32::from_rgb(76, 175, 80)),
                        );
                        ui.weak("The profile in use was removed; it stays connected until you disconnect.");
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
        if let Some(err) = self.last_connect_error.clone() {
            let mut dismiss = false;
            egui::Frame::new()
                .fill(Color32::from_rgba_unmultiplied(198, 40, 40, 28))
                .inner_margin(6.0)
                .corner_radius(4.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(Color32::from_rgb(229, 115, 115), "Connect failed");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                dismiss = true;
                            }
                            if ui.small_button("Copy").clicked() {
                                ui.ctx().copy_text(err.clone());
                            }
                            if ui.small_button("Logs").clicked() {
                                self.tab = Tab::Logs;
                            }
                        });
                    });
                    egui::ScrollArea::vertical()
                        .max_height(90.0)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(&err).monospace()).wrap());
                        });
                });
            if dismiss {
                self.last_connect_error = None;
            }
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
        // Not while a dialog is open or a text field is being edited (Ctrl+Enter there is typing).
        if connect && self.dialog.is_none() && !ctx.egui_wants_keyboard_input() {
            self.toggle_connection();
        }
        // Ctrl+V outside a text field imports from the clipboard.
        if paste
            && self.dialog.is_none()
            && self.tab == Tab::Profiles
            && !ctx.egui_wants_keyboard_input()
        {
            let pasted = ctx.input(|i| {
                i.events.iter().find_map(|e| match e {
                    egui::Event::Paste(t) => Some(t.clone()),
                    _ => None,
                })
            });
            if let Some(t) = pasted {
                self.import_pasted(&t);
            }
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

pub use sbox_core::sub::is_subscription_url;

/// Auto-update interval a new subscription starts with.
pub const DEFAULT_SUB_HOURS: u32 = 12;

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
        self.prune_highlight();
        if std::mem::take(&mut self.reveal) && self.window_hidden {
            self.show_window(ctx);
        }
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        storage.set_string(
            "sort",
            match self.sort {
                SortBy::None => "none",
                SortBy::Name => "name",
                SortBy::Latency => "latency",
            }
            .into(),
        );
        storage.set_string(
            "tab",
            match self.tab {
                Tab::Profiles => "profiles",
                Tab::Connections => "connections",
                Tab::Logs => "logs",
                Tab::Settings => "settings",
            }
            .into(),
        );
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
        // Stops the session, any core still starting and any test core, and clears the system proxy.
        self.backend.shutdown();
        let _ = self.store.save();
        let _ = self.settings.save(&self.data_dir);
    }
}
