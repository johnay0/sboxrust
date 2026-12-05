//! The bar at the bottom of the main window: which sing-box core is in use, and whether a newer one exists.

use egui::{Color32, RichText};

use crate::app::{App, Status};

const GREEN: Color32 = Color32::from_rgb(102, 187, 106);
const AMBER: Color32 = Color32::from_rgb(255, 183, 77);
const RED: Color32 = Color32::from_rgb(229, 115, 115);

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        match app.core_version.clone() {
            None => {
                ui.spinner();
                ui.weak("Checking the sing-box core…");
            }
            Some(Err(_)) => {
                ui.colored_label(RED, "⚠ sing-box core not found");
                if ui
                    .add_enabled(
                        !app.core_busy,
                        egui::Button::new(format!("Download {}", sbox_core::SING_BOX_VERSION))
                            .small(),
                    )
                    .clicked()
                {
                    app.install_core(Some(sbox_core::SING_BOX_VERSION.into()));
                }
            }
            Some(Ok(info)) => {
                ui.label(RichText::new(format!("sing-box {}", info.version)).strong())
                    .on_hover_text(format!("{}\n{}", info.origin.label(), info.path.display()));
                ui.weak(format!("({})", info.origin.label()));
                ui.separator();
                update_state(app, ui);
            }
        }
        if app.core_busy {
            ui.spinner();
            ui.weak("Downloading…");
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            app_version(app, ui);
        });
    });
}

fn update_state(app: &mut App, ui: &mut egui::Ui) {
    if app.checking_latest {
        ui.spinner();
        ui.weak("checking for updates…");
        return;
    }
    if let Some(latest) = app.core_update().map(str::to_owned) {
        ui.colored_label(AMBER, format!("{latest} available"));
        let custom = app
            .core_version
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .is_some_and(|i| i.origin == crate::backend::CoreOrigin::Custom);
        if custom {
            ui.weak("(custom core path: update it yourself)");
            release_notes(ui, &latest);
            return;
        }
        let running = app.status != Status::Stopped;
        let r = ui
            .add_enabled(
                !running && !app.core_busy,
                egui::Button::new("Update").small(),
            )
            .on_hover_text(format!(
                "{} (version {latest})",
                crate::views::settings::core_install_hint(app)
            ))
            .on_disabled_hover_text("Disconnect first");
        if r.clicked() {
            app.install_core(Some(latest.clone()));
        }
        release_notes(ui, &latest);
        return;
    }
    match &app.latest_core {
        Some(Ok(_)) => {
            ui.colored_label(GREEN, "✔ up to date");
        }
        Some(Err(e)) => {
            ui.colored_label(RED, "update check failed")
                .on_hover_text(e.as_str());
        }
        None => {
            ui.weak("not checked");
        }
    }
    if ui.small_button("Check now").clicked() {
        app.check_latest_core();
    }
}

fn release_notes(ui: &mut egui::Ui, version: &str) {
    ui.hyperlink_to(
        "release notes",
        format!("https://github.com/SagerNet/sing-box/releases/tag/v{version}"),
    );
}

/// Right side: this app's version and its update state.
fn app_version(app: &mut App, ui: &mut egui::Ui) {
    // Right-to-left layout: the first widget is the rightmost.
    if app.updating_app {
        ui.weak("Updating sboxrust…");
        ui.spinner();
        return;
    }
    match app.app_update.clone() {
        Some(Ok(Some(release))) => {
            if ui
                .button(format!("Update to {}", release.version))
                .clicked()
            {
                app.dialog = Some(crate::app::Dialog::ConfirmAppUpdate(release.clone()));
            }
            ui.colored_label(
                AMBER,
                format!(
                    "sboxrust {} → {} available",
                    sbox_core::selfupdate::CURRENT,
                    release.version
                ),
            );
        }
        Some(Err(e)) => {
            ui.colored_label(RED, format!("sboxrust {}", sbox_core::selfupdate::CURRENT))
                .on_hover_text(format!("Update check failed: {e}"));
        }
        Some(Ok(None)) => {
            ui.weak(format!("sboxrust {} ✔", sbox_core::selfupdate::CURRENT))
                .on_hover_text("sboxrust is up to date");
        }
        None => {
            ui.weak(format!("sboxrust {}", sbox_core::selfupdate::CURRENT));
        }
    }
}
