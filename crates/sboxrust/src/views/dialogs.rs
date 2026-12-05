use egui::RichText;
use sbox_core::link::Parsed;
use serde_json::Value;

use crate::app::{App, Dialog, is_subscription_url};

enum Outcome {
    Keep,
    Close,
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let Some(mut dialog) = app.dialog.take() else {
        return;
    };
    let outcome = match &mut dialog {
        Dialog::Import { text } => import(app, ctx, text),
        Dialog::Subscription {
            id,
            name,
            url,
            hours,
            user_agent,
        } => subscription(app, ctx, *id, name, url, hours, user_agent),
        Dialog::EditProfile {
            id,
            name,
            json,
            extra,
            error,
        } => edit_profile(app, ctx, *id, name, json, extra, error),
        Dialog::ConfirmDelete { ids } => {
            let ids = ids.clone();
            let in_use = app.status == crate::app::Status::Running
                && app.running_profile.is_some_and(|p| ids.contains(&p));
            let note = if in_use {
                "\n\nOne of them is in use; the connection stays up until you disconnect."
            } else {
                ""
            };
            confirm(
                ctx,
                &format!("Delete {} profile(s)?{note}", ids.len()),
                || {
                    app.store.remove_profiles(&ids);
                    app.highlight.retain(|h| !ids.contains(h));
                    app.save_store();
                },
            )
        }
        Dialog::ConfirmDeleteGroup { id } => {
            let id = *id;
            let name = app
                .store
                .group(id)
                .map(|g| g.name.clone())
                .unwrap_or_default();
            let in_use = app.status == crate::app::Status::Running
                && app
                    .running_profile
                    .and_then(|p| app.store.profile(p))
                    .is_some_and(|p| p.group == id);
            let note = if in_use {
                "\n\nIt holds the profile in use; the connection stays up until you disconnect."
            } else {
                ""
            };
            confirm(
                ctx,
                &format!("Delete group \"{name}\" and its profiles?{note}"),
                || {
                    app.store.remove_group(id);
                    if app.group == id {
                        app.group = sbox_core::model::DEFAULT_GROUP;
                    }
                    app.save_store();
                },
            )
        }
        Dialog::Privileges => privileges(app, ctx),
        Dialog::CloseToTray => close_to_tray(app, ctx),
        Dialog::ConfirmAppUpdate(r) => confirm_app_update(app, ctx, r.clone()),
        Dialog::Qr {
            title,
            link,
            texture,
        } => qr(ctx, title, link, texture),
    };
    if matches!(outcome, Outcome::Keep) && app.dialog.is_none() {
        app.dialog = Some(dialog);
    }
}

fn modal(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    content: impl FnOnce(&mut egui::Ui) -> Outcome,
) -> Outcome {
    let r = egui::Modal::new(egui::Id::unique(id)).show(ctx, |ui| {
        ui.set_width(width);
        content(ui)
    });
    if r.should_close() {
        Outcome::Close
    } else {
        r.inner
    }
}

/// A modal with text the user types: Escape or a click beside it doesn't close it (and lose the text); only its
/// own buttons do.
fn form_modal(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    content: impl FnOnce(&mut egui::Ui) -> Outcome,
) -> Outcome {
    egui::Modal::new(egui::Id::unique(id))
        .show(ctx, |ui| {
            ui.set_width(width);
            content(ui)
        })
        .inner
}

fn buttons(ui: &mut egui::Ui, ok: &str, ok_enabled: bool) -> (bool, bool) {
    let mut res = (false, false);
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            res.0 = ui.add_enabled(ok_enabled, egui::Button::new(ok)).clicked();
            res.1 = ui.button("Cancel").clicked();
        });
    });
    res
}

fn confirm(ctx: &egui::Context, text: &str, on_yes: impl FnOnce()) -> Outcome {
    modal(ctx, "confirm", 340.0, |ui| {
        ui.label(text);
        let (yes, no) = buttons(ui, "Delete", true);
        if yes {
            on_yes();
            Outcome::Close
        } else if no {
            Outcome::Close
        } else {
            Outcome::Keep
        }
    })
}

fn import(app: &mut App, ctx: &egui::Context, text: &mut String) -> Outcome {
    let mut result = Outcome::Keep;
    let mut do_import = None;
    let mut as_sub = None;
    form_modal(ctx, "import", 620.0, |ui| {
        ui.heading("Import");
        ui.label("Paste share links (one per line), base64 subscription content, Clash YAML or sing-box JSON — or a subscription URL.");
        egui::ScrollArea::vertical()
            .max_height(320.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(text)
                        .code_editor()
                        .desired_rows(12)
                        .desired_width(f32::INFINITY)
                        .hint_text("vless://…\nhy2://…\nhttps://provider.example/sub/…"),
                );
            });
        let t = text.trim();
        let is_url = is_subscription_url(t);
        let (ok, cancel) = buttons(
            ui,
            if is_url { "Add subscription" } else { "Import" },
            !t.is_empty(),
        );
        if ok {
            if is_url {
                as_sub = Some(t.to_owned());
            } else {
                do_import = Some(t.to_owned());
            }
        }
        if cancel {
            result = Outcome::Close;
        }
        Outcome::Keep
    });
    if let Some(t) = do_import
        && app.import_text(&t)
    {
        result = Outcome::Close;
    }
    if let Some(url) = as_sub {
        app.dialog = Some(Dialog::Subscription {
            id: None,
            name: String::new(),
            url,
            hours: crate::app::DEFAULT_SUB_HOURS,
            user_agent: String::new(),
        });
        result = Outcome::Close;
    }
    result
}

fn subscription(
    app: &mut App,
    ctx: &egui::Context,
    id: Option<u64>,
    name: &mut String,
    url: &mut String,
    hours: &mut u32,
    user_agent: &mut String,
) -> Outcome {
    let default_ua = app.settings.subscription_user_agent.clone();
    form_modal(ctx, "sub", 520.0, |ui| {
        ui.heading(if id.is_some() {
            "Edit group"
        } else {
            "Add subscription"
        });
        egui::Grid::new("subgrid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(name)
                        .hint_text("My provider")
                        .desired_width(360.0),
                );
                ui.end_row();
                ui.label("URL");
                ui.add(
                    egui::TextEdit::singleline(url)
                        .hint_text("https://… (empty for a manual group)")
                        .desired_width(360.0),
                );
                ui.end_row();
                ui.label("Auto update");
                ui.horizontal(|ui| {
                    ui.add(egui::DragValue::new(hours).range(0..=720).suffix(" h"));
                    ui.weak("0 = manual");
                });
                ui.end_row();
                ui.label("User-Agent");
                ui.add(
                    egui::TextEdit::singleline(user_agent)
                        .hint_text(default_ua.as_str())
                        .desired_width(360.0),
                )
                .on_hover_text("Some providers send a different format or node list depending on the User-Agent. Empty: the one in Settings → Core.");
                ui.end_row();
            });
        let valid = url.trim().is_empty()
            || url.trim().starts_with("http://")
            || url.trim().starts_with("https://");
        let (ok, cancel) = buttons(
            ui,
            "Save",
            valid && (!name.trim().is_empty() || !url.trim().is_empty()),
        );
        if ok {
            let n = if name.trim().is_empty() {
                "Subscription".to_owned()
            } else {
                name.trim().to_owned()
            };
            let u = url.trim().to_owned();
            let gid = match id {
                Some(gid) => {
                    if let Some(g) = app.store.group_mut(gid) {
                        g.name = n;
                        g.url = u.clone();
                        g.auto_update_hours = *hours;
                        g.user_agent = user_agent.trim().to_owned();
                    }
                    gid
                }
                None => {
                    let gid = app.store.add_group(&n, &u);
                    if let Some(g) = app.store.group_mut(gid) {
                        g.auto_update_hours = *hours;
                        g.user_agent = user_agent.trim().to_owned();
                    }
                    gid
                }
            };
            app.save_store();
            app.group = gid;
            if !u.is_empty() {
                app.update_group(gid);
            }
            return Outcome::Close;
        }
        if cancel {
            Outcome::Close
        } else {
            Outcome::Keep
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn edit_profile(
    app: &mut App,
    ctx: &egui::Context,
    id: Option<u64>,
    name: &mut String,
    json: &mut String,
    extra: &mut String,
    error: &mut String,
) -> Outcome {
    form_modal(ctx, "edit", 680.0, |ui| {
        ui.heading(if id.is_some() {
            "Edit profile"
        } else {
            "New profile"
        });
        ui.horizontal(|ui| {
            ui.label("Name");
            ui.add(egui::TextEdit::singleline(name).desired_width(400.0));
        });
        ui.label(RichText::new("sing-box outbound / endpoint JSON (without \"tag\")").strong());
        ui.horizontal(|ui| {
            ui.weak("Any sing-box protocol works here; see");
            ui.hyperlink_to(
                "sing-box docs",
                "https://sing-box.sagernet.org/configuration/outbound/",
            );
        });
        egui::ScrollArea::vertical()
            .id_salt("json")
            .max_height(360.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(json)
                        .code_editor()
                        .desired_rows(16)
                        .desired_width(f32::INFINITY),
                );
            });
        egui::CollapsingHeader::new("Helper outbounds (detour chain)")
            .default_open(!extra.is_empty())
            .show(ui, |ui| {
                ui.weak("JSON array of outbounds referenced by \"detour\" (tags are local to this profile).");
                ui.add(egui::TextEdit::multiline(extra).code_editor().desired_rows(5).desired_width(f32::INFINITY));
            });
        if !error.is_empty() {
            ui.colored_label(egui::Color32::from_rgb(229, 115, 115), error.as_str());
        }
        let (ok, cancel) = buttons(ui, "Save", !name.trim().is_empty());
        if ok {
            match parse_edit(json, extra) {
                Ok((outbound, extra_v)) => {
                    match id {
                        Some(id) => {
                            if let Some(p) = app.store.profile_mut(id) {
                                p.name = name.trim().to_owned();
                                p.outbound = outbound;
                                p.extra = extra_v;
                                p.latency = None;
                            }
                        }
                        None => {
                            let group = match app.store.group(app.group) {
                                Some(g) if g.url.is_empty() => g.id,
                                _ => sbox_core::model::DEFAULT_GROUP,
                            };
                            app.store.add_profiles(
                                group,
                                vec![Parsed {
                                    name: name.trim().to_owned(),
                                    outbound,
                                    extra: extra_v,
                                }],
                            );
                        }
                    }
                    app.save_store();
                    if id.is_some()
                        && app.status == crate::app::Status::Running
                        && app.running_included.contains(&id.unwrap_or(0))
                    {
                        app.needs_restart = true;
                    }
                    return Outcome::Close;
                }
                Err(e) => *error = e,
            }
        }
        if cancel {
            Outcome::Close
        } else {
            Outcome::Keep
        }
    })
}

fn parse_edit(json: &str, extra: &str) -> Result<(Value, Vec<Value>), String> {
    let mut v: Value = serde_json::from_str(json).map_err(|e| format!("Invalid JSON: {e}"))?;
    let obj = v
        .as_object_mut()
        .ok_or("The outbound must be a JSON object")?;
    if obj
        .get("type")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err("Missing \"type\"".into());
    }
    obj.remove("tag");
    let extra_v: Vec<Value> = if extra.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(extra).map_err(|e| format!("Helper outbounds: {e}"))?
    };
    Ok((v, extra_v))
}

fn confirm_app_update(
    app: &mut App,
    ctx: &egui::Context,
    release: sbox_core::selfupdate::Release,
) -> Outcome {
    modal(ctx, "appupdate", 420.0, |ui| {
        ui.heading(format!("Update sboxrust to {}?", release.version));
        ui.label(format!(
            "sboxrust {} will download the new version, verify it, install it and restart.",
            sbox_core::selfupdate::CURRENT
        ));
        if app.status != crate::app::Status::Stopped {
            ui.label("The connection is stopped for a moment and comes back after the restart.");
        }
        if cfg!(target_os = "linux") {
            ui.weak(
                "If TUN mode was granted privileges, you will be asked again after the update.",
            );
        }
        ui.hyperlink_to("What's new", &release.url);
        let (ok, cancel) = buttons(ui, "Update and restart", true);
        if ok {
            app.update_app(release.clone());
            Outcome::Close
        } else if cancel {
            Outcome::Close
        } else {
            Outcome::Keep
        }
    })
}

fn close_to_tray(app: &mut App, ctx: &egui::Context) -> Outcome {
    modal(ctx, "closetray", 420.0, |ui| {
        ui.heading("Keep running in the tray?");
        ui.label("Closing the window can keep sboxrust running in the system tray, so your connection stays up. Use Quit in the tray menu to exit.");
        ui.weak("You can change this later in Settings → Application.");
        ui.add_space(8.0);
        let mut out = Outcome::Keep;
        ui.horizontal(|ui| {
            if ui.button("Minimize to tray").clicked() {
                app.settings.close_to_tray = true;
                app.settings.tray_hint_shown = true;
                app.save_settings();
                app.hide_window(ui.ctx());
                out = Outcome::Close;
            }
            if ui.button("Quit").clicked() {
                app.settings.close_to_tray = false;
                app.settings.tray_hint_shown = true;
                app.save_settings();
                app.quit(ui.ctx());
                out = Outcome::Close;
            }
        });
        out
    })
}

fn privileges(app: &mut App, ctx: &egui::Context) -> Outcome {
    modal(ctx, "priv", 460.0, |ui| {
        ui.heading("TUN needs privileges");
        ui.label(sbox_core::privilege::grant_description());
        ui.add_space(8.0);
        let mut out = Outcome::Keep;
        ui.horizontal(|ui| {
            if cfg!(windows) {
                if ui.button("Restart as administrator").clicked() {
                    if let Err(e) = crate::views::settings::restart_elevated(ui.ctx()) {
                        app.error(e);
                    }
                    out = Outcome::Close;
                }
            } else if ui.button("Grant and connect").clicked() {
                app.connect_after_grant = true;
                app.backend.grant(&app.settings);
                out = Outcome::Close;
            }
            if ui.button("Connect without TUN").clicked() {
                app.settings.tun = false;
                app.save_settings();
                app.connect();
                out = Outcome::Close;
            }
            if ui.button("Cancel").clicked() {
                out = Outcome::Close;
            }
        });
        out
    })
}

fn qr(
    ctx: &egui::Context,
    title: &str,
    link: &str,
    texture: &mut Option<egui::TextureHandle>,
) -> Outcome {
    if texture.is_none() {
        *texture = qr_texture(ctx, link);
    }
    modal(ctx, "qr", 340.0, |ui| {
        ui.vertical_centered(|ui| {
            ui.heading(title);
            match texture {
                Some(t) => {
                    ui.image((t.id(), egui::vec2(300.0, 300.0)));
                }
                None => {
                    ui.label("The link is too long for a QR code.");
                }
            }
        });
        let mut out = Outcome::Keep;
        ui.horizontal(|ui| {
            if ui.button("Copy link").clicked() {
                ui.ctx().copy_text(link.to_owned());
            }
            if ui.button("Close").clicked() {
                out = Outcome::Close;
            }
        });
        out
    })
}

fn qr_texture(ctx: &egui::Context, link: &str) -> Option<egui::TextureHandle> {
    let code = qrcodegen::QrCode::encode_text(link, qrcodegen::QrCodeEcc::Medium).ok()?;
    let border = 2;
    let n = code.size() + border * 2;
    let scale = 6;
    let px = (n * scale) as usize;
    let mut pixels = vec![egui::Color32::WHITE; px * px];
    for y in 0..n {
        for x in 0..n {
            if code.get_module(x - border, y - border) {
                for dy in 0..scale {
                    for dx in 0..scale {
                        pixels[((y * scale + dy) as usize) * px + (x * scale + dx) as usize] =
                            egui::Color32::BLACK;
                    }
                }
            }
        }
    }
    let img = egui::ColorImage::new([px, px], pixels);
    Some(ctx.load_texture("qr", img, egui::TextureOptions::NEAREST))
}
