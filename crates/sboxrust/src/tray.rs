//! System tray icon: connection status, the active profile, Connect/Disconnect, Show and Quit.
//!
//! Linux uses StatusNotifierItem over D-Bus (`ksni`, pure Rust, no GTK); Windows and macOS use `tray-icon`.
//! Menu clicks arrive as [`TrayCmd`]s on a channel and wake the UI with `request_repaint`, so they are handled
//! even while the window is hidden.

use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCmd {
    Show,
    ToggleConnection,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrayState {
    pub connected: bool,
    pub busy: bool,
    pub profile: Option<String>,
}

impl TrayState {
    pub fn status_line(&self) -> String {
        match (self.connected, self.busy, &self.profile) {
            (_, true, _) => "Working…".into(),
            (true, _, Some(p)) => format!("Connected: {p}"),
            (true, _, None) => "Connected".into(),
            (false, _, _) => "Disconnected".into(),
        }
    }
    pub fn toggle_label(&self) -> &'static str {
        if self.connected {
            "Disconnect"
        } else {
            "Connect"
        }
    }
    #[cfg_attr(target_os = "linux", allow(dead_code))] // ksni shows the status line instead
    pub fn tooltip(&self) -> String {
        format!("sboxrust — {}", self.status_line())
    }
}

/// The tray icon images: full colour when connected, faded grey when not.
struct Icons {
    size: u32,
    on: Vec<u8>,
    off: Vec<u8>,
}

fn icons() -> Option<Icons> {
    let img = image::load_from_memory_with_format(
        include_bytes!("../../../assets/icon.png"),
        image::ImageFormat::Png,
    )
    .ok()?;
    let size = 64;
    let on = img
        .resize(size, size, image::imageops::FilterType::Triangle)
        .into_rgba8()
        .into_raw();
    let off = on
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|p| {
            let l = (0.3 * p[0] as f32 + 0.59 * p[1] as f32 + 0.11 * p[2] as f32) as u8;
            [l, l, l, (p[3] as f32 * 0.75) as u8]
        })
        .collect();
    Some(Icons { size, on, off })
}

pub struct Tray {
    imp: imp::Tray,
    last: Option<TrayState>,
}

impl Tray {
    /// Creates the tray icon. `None` when the desktop has no tray (e.g. GNOME without the AppIndicator
    /// extension), in which case closing the window must quit instead of hiding it.
    pub fn new(ctx: &egui::Context, tx: Sender<TrayCmd>) -> Option<Tray> {
        let icons = icons()?;
        match imp::Tray::new(ctx.clone(), tx, icons) {
            Ok(imp) => Some(Tray { imp, last: None }),
            Err(e) => {
                log::warn!("no system tray: {e}");
                None
            }
        }
    }

    /// Whether a tray host is currently showing the icon.
    pub fn available(&self) -> bool {
        self.imp.available()
    }

    pub fn update(&mut self, state: TrayState) {
        if self.last.as_ref() != Some(&state) {
            self.imp.update(&state);
            self.last = Some(state);
        }
    }
}

pub fn send(tx: &Sender<TrayCmd>, ctx: &egui::Context, cmd: TrayCmd) {
    let _ = tx.send(cmd);
    ctx.request_repaint();
}

#[cfg(target_os = "linux")]
mod imp {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::Sender;

    use ksni::blocking::TrayMethods;
    use ksni::menu::{MenuItem, StandardItem};

    use super::{Icons, TrayCmd, TrayState, send};

    struct Sni {
        state: TrayState,
        tx: Sender<TrayCmd>,
        ctx: egui::Context,
        on: ksni::Icon,
        off: ksni::Icon,
        online: Arc<AtomicBool>,
    }

    /// RGBA → ARGB32 in network byte order, as the StatusNotifierItem spec wants.
    fn argb(size: u32, rgba: &[u8]) -> ksni::Icon {
        let data = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[3], p[0], p[1], p[2]])
            .collect();
        ksni::Icon {
            width: size as i32,
            height: size as i32,
            data,
        }
    }

    fn item(label: String, enabled: bool, cmd: Option<TrayCmd>) -> MenuItem<Sni> {
        StandardItem {
            label,
            enabled,
            activate: Box::new(move |t: &mut Sni| {
                if let Some(c) = cmd {
                    send(&t.tx, &t.ctx, c);
                }
            }),
            ..Default::default()
        }
        .into()
    }

    impl ksni::Tray for Sni {
        fn id(&self) -> String {
            "sboxrust".into()
        }
        fn title(&self) -> String {
            "sboxrust".into()
        }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            vec![if self.state.connected {
                self.on.clone()
            } else {
                self.off.clone()
            }]
        }
        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip {
                title: "sboxrust".into(),
                description: self.state.status_line(),
                ..Default::default()
            }
        }
        fn activate(&mut self, _x: i32, _y: i32) {
            send(&self.tx, &self.ctx, TrayCmd::Show);
        }
        fn menu(&self) -> Vec<MenuItem<Self>> {
            vec![
                item(self.state.status_line(), false, None),
                MenuItem::Separator,
                item("Show sboxrust".into(), true, Some(TrayCmd::Show)),
                item(
                    self.state.toggle_label().into(),
                    !self.state.busy,
                    Some(TrayCmd::ToggleConnection),
                ),
                MenuItem::Separator,
                item("Quit".into(), true, Some(TrayCmd::Quit)),
            ]
        }
        fn watcher_online(&self) {
            self.online.store(true, Ordering::Relaxed);
        }
        fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
            // Keep the service alive: a panel restart brings the watcher back.
            self.online.store(false, Ordering::Relaxed);
            true
        }
    }

    pub struct Tray {
        handle: ksni::blocking::Handle<Sni>,
        online: Arc<AtomicBool>,
    }

    impl Tray {
        pub fn new(ctx: egui::Context, tx: Sender<TrayCmd>, icons: Icons) -> Result<Self, String> {
            let online = Arc::new(AtomicBool::new(true));
            let sni = Sni {
                state: TrayState::default(),
                tx,
                ctx,
                on: argb(icons.size, &icons.on),
                off: argb(icons.size, &icons.off),
                online: online.clone(),
            };
            let handle = sni.spawn().map_err(|e| e.to_string())?;
            Ok(Self { handle, online })
        }

        pub fn available(&self) -> bool {
            self.online.load(Ordering::Relaxed) && !self.handle.is_closed()
        }

        pub fn update(&mut self, state: &TrayState) {
            let state = state.clone();
            self.handle.update(move |t| t.state = state);
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            self.handle.shutdown();
        }
    }
}

#[cfg(any(windows, target_os = "macos"))]
mod imp {
    use std::sync::mpsc::Sender;

    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    use super::{Icons, TrayCmd, TrayState, send};

    pub struct Tray {
        icon: TrayIcon,
        status: MenuItem,
        toggle: MenuItem,
        on: Icon,
        off: Icon,
    }

    impl Tray {
        pub fn new(ctx: egui::Context, tx: Sender<TrayCmd>, icons: Icons) -> Result<Self, String> {
            let on =
                Icon::from_rgba(icons.on, icons.size, icons.size).map_err(|e| e.to_string())?;
            let off =
                Icon::from_rgba(icons.off, icons.size, icons.size).map_err(|e| e.to_string())?;
            let status = MenuItem::new("Disconnected", false, None);
            let show = MenuItem::new("Show sboxrust", true, None);
            let toggle = MenuItem::new("Connect", true, None);
            let quit = MenuItem::new("Quit", true, None);
            let menu = Menu::new();
            menu.append_items(&[
                &status,
                &PredefinedMenuItem::separator(),
                &show,
                &toggle,
                &PredefinedMenuItem::separator(),
                &quit,
            ])
            .map_err(|e| e.to_string())?;
            let ids: [(MenuId, TrayCmd); 3] = [
                (show.id().clone(), TrayCmd::Show),
                (toggle.id().clone(), TrayCmd::ToggleConnection),
                (quit.id().clone(), TrayCmd::Quit),
            ];
            let (mtx, mctx) = (tx.clone(), ctx.clone());
            // muda 0.22 takes the handler as an `Arc`.
            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
                if let Some((_, cmd)) = ids.iter().find(|(id, _)| *id == e.id) {
                    send(&mtx, &mctx, *cmd);
                }
            })));
            // A left click on the icon brings the window back (the menu is on the right click).
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = e
                {
                    send(&tx, &ctx, TrayCmd::Show);
                }
            }));
            let icon = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip("sboxrust")
                .with_icon(off.clone())
                .build()
                .map_err(|e| e.to_string())?;
            Ok(Self {
                icon,
                status,
                toggle,
                on,
                off,
            })
        }

        pub fn available(&self) -> bool {
            true
        }

        pub fn update(&mut self, state: &TrayState) {
            self.status.set_text(state.status_line());
            self.toggle.set_text(state.toggle_label());
            self.toggle.set_enabled(!state.busy);
            let _ = self.icon.set_tooltip(Some(state.tooltip()));
            let _ = self.icon.set_icon(Some(if state.connected {
                self.on.clone()
            } else {
                self.off.clone()
            }));
        }
    }
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
mod imp {
    use std::sync::mpsc::Sender;

    use super::{Icons, TrayCmd, TrayState};

    pub struct Tray;

    impl Tray {
        pub fn new(_: egui::Context, _: Sender<TrayCmd>, _: Icons) -> Result<Self, String> {
            Err("no tray support on this platform".into())
        }
        pub fn available(&self) -> bool {
            false
        }
        pub fn update(&mut self, _: &TrayState) {}
    }
}
