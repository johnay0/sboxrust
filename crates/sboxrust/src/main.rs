#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod backend;
mod fonts;
mod icon;
mod instance;
mod tray;
mod views;

use std::path::PathBuf;

fn main() -> eframe::Result {
    let mut data_dir: Option<PathBuf> = None;
    let mut connect = false;
    let mut minimized = false;
    let mut wait_previous = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data-dir" => data_dir = args.next().map(PathBuf::from),
            "--connect" => connect = true,
            "--minimized" => minimized = true,
            "--wait-previous" => wait_previous = true,
            "--version" | "-V" => {
                println!(
                    "sboxrust {} (sing-box {})",
                    env!("CARGO_PKG_VERSION"),
                    sbox_core::SING_BOX_VERSION
                );
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "sboxrust [--data-dir DIR] [--connect] [--minimized]\n\nGUI for the sing-box proxy core."
                );
                return Ok(());
            }
            _ => {}
        }
    }
    let data_dir = sbox_core::paths::data_dir(data_dir.as_deref());
    let _ = std::fs::create_dir_all(&data_dir);

    // One copy per data folder: a second launch brings the running window forward.
    let instance = match instance::acquire(&data_dir, wait_previous) {
        Ok(p) => p,
        Err(instance::AlreadyRunning) => return Ok(()),
    };

    // Leftovers of a previous self-update (renamed executables on Windows).
    sbox_core::selfupdate::cleanup();
    // A core or a system proxy left behind by a copy that crashed or was killed.
    let notices = sbox_core::session::recover(&data_dir);
    let (settings, settings_error) = sbox_core::settings::Settings::load_checked(&data_dir);
    let (force_x11, can_hide) = window_backend();
    let hidden = (minimized || settings.start_minimized) && can_hide;

    let viewport = egui::ViewportBuilder::default()
        .with_title("sboxrust")
        .with_app_id("sboxrust")
        .with_inner_size([1060.0, 680.0])
        .with_min_inner_size([720.0, 420.0])
        .with_icon(icon::icon_data());
    let mut options = eframe::NativeOptions {
        viewport,
        persistence_path: Some(data_dir.join("window.ron")),
        ..Default::default()
    };
    if force_x11 {
        options.event_loop_builder = Some(Box::new(|builder| {
            #[cfg(target_os = "linux")]
            {
                use winit::platform::x11::EventLoopBuilderExtX11;
                builder.with_x11();
            }
            let _ = builder;
        }));
    }
    let startup = app::Startup {
        data_dir,
        settings,
        errors: settings_error.into_iter().collect(),
        notices,
        connect,
        hidden,
        can_hide,
        instance,
    };
    eframe::run_native(
        "sboxrust",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, startup)))),
    )
}

/// Native Wayland cannot hide a window or bring a minimized one back, which "minimize to tray" needs. On Linux
/// the window therefore uses X11 (XWayland on Wayland desktops) whenever an X display is available;
/// `SBOXRUST_WAYLAND=1` opts into native Wayland, where closing the window quits instead.
/// Returns (force X11, window can be hidden and shown again).
fn window_backend() -> (bool, bool) {
    if !cfg!(target_os = "linux") {
        return (false, true);
    }
    let has_x = std::env::var_os("DISPLAY").is_some_and(|d| !d.is_empty());
    let want_wayland = std::env::var_os("SBOXRUST_WAYLAND").is_some_and(|v| v == "1");
    if has_x && !want_wayland {
        (true, true)
    } else {
        let on_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        (false, !on_wayland && has_x)
    }
}
