#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod backend;
mod fonts;
mod icon;
mod views;

use std::path::PathBuf;

fn main() -> eframe::Result {
    let mut data_dir: Option<PathBuf> = None;
    let mut connect = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data-dir" => data_dir = args.next().map(PathBuf::from),
            "--connect" => connect = true,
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
                    "sboxrust [--data-dir DIR] [--connect]\n\nGUI for the sing-box proxy core."
                );
                return Ok(());
            }
            _ => {}
        }
    }
    let data_dir = sbox_core::paths::data_dir(data_dir.as_deref());
    let _ = std::fs::create_dir_all(&data_dir);

    let viewport = egui::ViewportBuilder::default()
        .with_title("sboxrust")
        .with_app_id("sboxrust")
        .with_inner_size([1060.0, 680.0])
        .with_min_inner_size([720.0, 420.0])
        .with_icon(icon::icon_data());
    let options = eframe::NativeOptions {
        viewport,
        persistence_path: Some(data_dir.join("window.ron")),
        ..Default::default()
    };
    eframe::run_native(
        "sboxrust",
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, data_dir, connect)))),
    )
}
