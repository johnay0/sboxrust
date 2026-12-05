use egui::RichText;
use sbox_core::settings::{DnsStrategy, Settings, Theme, TunStack};

use crate::app::{App, Status};

/// Common country codes offered for "bypass"; any code works when typed.
const COUNTRIES: &[(&str, &str)] = &[
    ("cn", "China"),
    ("ir", "Iran"),
    ("ru", "Russia"),
    ("tr", "Türkiye"),
    ("ae", "UAE"),
    ("sa", "Saudi Arabia"),
    ("pk", "Pakistan"),
    ("by", "Belarus"),
    ("tm", "Turkmenistan"),
    ("vn", "Vietnam"),
    ("mm", "Myanmar"),
    ("eg", "Egypt"),
];

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let before = app.settings.clone();
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(760.0);
        section(ui, "Proxy");
        egui::Grid::new("inbounds").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("Mixed (SOCKS + HTTP) port");
            ui.add(egui::DragValue::new(&mut app.settings.mixed_port).range(1..=65535));
            ui.end_row();
            ui.label("Allow LAN connections");
            ui.checkbox(&mut app.settings.allow_lan, "Listen on all interfaces");
            ui.end_row();
            ui.label("Sniff destinations");
            ui.checkbox(&mut app.settings.sniff, "Detect domains (TLS/HTTP/QUIC) for routing");
            ui.end_row();
        });

        section(ui, "TUN");
        egui::Grid::new("tun").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("Stack");
            egui::ComboBox::from_id_salt("stack")
                .selected_text(app.settings.tun_stack.as_str())
                .show_ui(ui, |ui| {
                    for s in TunStack::ALL {
                        ui.selectable_value(&mut app.settings.tun_stack, s, s.as_str());
                    }
                });
            ui.end_row();
            ui.label("MTU");
            ui.add(egui::DragValue::new(&mut app.settings.tun_mtu).range(1280..=65535));
            ui.end_row();
            ui.label("Strict route");
            ui.checkbox(&mut app.settings.tun_strict_route, "Prevent leaks (recommended)");
            ui.end_row();
            ui.label("IPv6");
            ui.checkbox(&mut app.settings.tun_ipv6, "Route IPv6 through TUN");
            ui.end_row();
            ui.label("Privileges");
            ui.horizontal(|ui| {
                let core = sbox_core::session::locate_core(&app.settings, &app.data_dir);
                match &core {
                    Ok(c) if sbox_core::privilege::core_has_privileges(c) => {
                        ui.label("granted");
                    }
                    Ok(_) => {
                        ui.label("not granted");
                        if cfg!(windows) {
                            if ui.button("Restart as administrator").clicked()
                                && let Err(e) = restart_elevated(ui.ctx())
                            {
                                app.error(e);
                            }
                        } else if ui.button("Grant…").on_hover_text(sbox_core::privilege::grant_description()).clicked() {
                            app.backend.grant(&app.settings);
                        }
                    }
                    Err(_) => {
                        ui.weak("no core");
                    }
                }
            });
            ui.end_row();
        });

        section(ui, "Routing");
        egui::Grid::new("routing").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("Bypass LAN");
            ui.checkbox(&mut app.settings.bypass_lan, "Private addresses go direct");
            ui.end_row();
            ui.label("Block ads");
            ui.checkbox(&mut app.settings.block_ads, "geosite-category-ads-all");
            ui.end_row();
            ui.label("Direct countries");
            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    for (cc, name) in COUNTRIES {
                        let mut on = app.settings.bypass_countries.iter().any(|c| c == cc);
                        if ui.toggle_value(&mut on, format!("{} {name}", cc.to_uppercase())).changed() {
                            if on {
                                app.settings.bypass_countries.push((*cc).into());
                            } else {
                                app.settings.bypass_countries.retain(|c| c != cc);
                            }
                        }
                    }
                });
                // Edited through a buffer so partial input ("c", "cn,") survives until it is complete.
                let mut text = app
                    .countries_edit
                    .clone()
                    .unwrap_or_else(|| app.settings.bypass_countries.join(", "));
                let r = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .hint_text("country codes, e.g. cn, ir")
                        .desired_width(300.0),
                );
                if r.changed() {
                    let codes: Vec<String> = text
                        .split([',', ' '])
                        .map(|s| s.trim().to_lowercase())
                        .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
                        .collect();
                    if codes != app.settings.bypass_countries {
                        app.settings.bypass_countries = codes;
                    }
                }
                app.countries_edit = r.has_focus().then_some(text);
                ui.weak("Sites and IPs of these countries skip the proxy in Rule mode.");
            });
            ui.end_row();
        });
        ui.add_space(6.0);
        ui.label(RichText::new("Custom rules").strong());
        ui.weak("One per line: example.com (and subdomains), full:host, keyword:x, regex:x, 1.2.3.0/24, process:name or process:/path/to/app, port:443 or port:8000-9000, geosite:netflix, geoip:us. # starts a comment.");
        ui.columns(3, |cols| {
            for (ui, (label, text)) in cols.iter_mut().zip([
                ("Proxy", &mut app.settings.proxy_rules),
                ("Direct", &mut app.settings.direct_rules),
                ("Block", &mut app.settings.block_rules),
            ]) {
                ui.label(label);
                ui.add(egui::TextEdit::multiline(text).code_editor().desired_rows(6).desired_width(f32::INFINITY));
                // Lines sing-box would never match are ignored; say which.
                for p in sbox_core::config::rule_line_problems(text).iter().take(5) {
                    ui.colored_label(egui::Color32::from_rgb(229, 115, 115), format!("Ignored {p}"));
                }
            }
        });
        ui.horizontal(|ui| {
            let busy = app.rule_sets_busy;
            if ui.add_enabled(!busy, egui::Button::new(if busy { "Downloading…" } else { "Update rule sets" })).clicked() {
                let sets = sbox_core::config::wanted_rule_sets(&app.settings);
                if sets.is_empty() {
                    app.notice("No rule sets are used by the current settings");
                } else {
                    app.rule_sets_busy = true;
                    let proxy = app.mixed_proxy_url();
                    app.backend.download_rule_sets(&app.settings, sets, proxy, true);
                }
            }
            ui.weak("Rule sets come from SagerNet/sing-geoip and sing-geosite.");
        });

        section(ui, "DNS");
        egui::Grid::new("dns").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("Remote DNS (through proxy)");
            ui.add(egui::TextEdit::singleline(&mut app.settings.remote_dns).desired_width(320.0));
            ui.end_row();
            ui.label("Direct DNS");
            ui.add(egui::TextEdit::singleline(&mut app.settings.direct_dns).desired_width(320.0))
                .on_hover_text("local (system), 223.5.5.5, tls://1.1.1.1, https://dns.google/dns-query, dhcp://auto …");
            ui.end_row();
            ui.label("Strategy");
            egui::ComboBox::from_id_salt("dnsstrategy")
                .selected_text(app.settings.dns_strategy.as_str())
                .show_ui(ui, |ui| {
                    for s in DnsStrategy::ALL {
                        ui.selectable_value(&mut app.settings.dns_strategy, s, s.as_str());
                    }
                });
            ui.end_row();
        });

        section(ui, "Core");
        egui::Grid::new("core").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("sing-box");
            ui.vertical(|ui| {
                match &app.core_version {
                    Some(Ok(v)) => ui.label(format!("{}  ({}, {})", v.version, v.origin.label(), v.path.display())),
                    Some(Err(e)) => ui.colored_label(egui::Color32::from_rgb(229, 115, 115), e),
                    None => ui.spinner(),
                };
                ui.horizontal(|ui| {
                    let busy = app.core_busy;
                    let running = app.status == Status::Running;
                    let enabled = !busy && !running;
                    let hint = if running {
                        "Disconnect first".to_owned()
                    } else {
                        core_install_hint(app)
                    };
                    let hint = hint.as_str();
                    if ui
                        .add_enabled(enabled, egui::Button::new(format!("Install {}", sbox_core::SING_BOX_VERSION)))
                        .on_hover_text(hint)
                        .clicked()
                    {
                        app.install_core(Some(sbox_core::SING_BOX_VERSION.into()));
                    }
                    if ui.add_enabled(enabled, egui::Button::new("Update to latest")).on_hover_text(hint).clicked() {
                        app.install_core(None);
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            });
            ui.end_row();
            ui.label("Custom core path");
            ui.add(egui::TextEdit::singleline(&mut app.settings.core_path).hint_text("auto").desired_width(320.0));
            ui.end_row();
            ui.label("Log level");
            egui::ComboBox::from_id_salt("loglevel")
                .selected_text(app.settings.log_level.clone())
                .show_ui(ui, |ui| {
                    for l in ["trace", "debug", "info", "warn", "error"] {
                        ui.selectable_value(&mut app.settings.log_level, l.to_owned(), l);
                    }
                });
            ui.end_row();
            ui.label("Latency test URL");
            ui.add(egui::TextEdit::singleline(&mut app.settings.test_url).desired_width(320.0));
            ui.end_row();
            ui.label("Latency timeout (ms)");
            ui.add(egui::DragValue::new(&mut app.settings.test_timeout_ms).range(500..=30000));
            ui.end_row();
        });

        section(ui, "Subscriptions");
        egui::Grid::new("subs").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("User-Agent");
            ui.add(egui::TextEdit::singleline(&mut app.settings.subscription_user_agent).desired_width(320.0));
            ui.end_row();
            ui.label("Update through proxy");
            ui.checkbox(&mut app.settings.sub_via_proxy, "Fetch through the running core");
            ui.end_row();
        });

        section(ui, "Application");
        egui::Grid::new("app").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
            ui.label("Theme");
            ui.horizontal(|ui| {
                ui.selectable_value(&mut app.settings.theme, Theme::System, "System");
                ui.selectable_value(&mut app.settings.theme, Theme::Dark, "Dark");
                ui.selectable_value(&mut app.settings.theme, Theme::Light, "Light");
            });
            ui.end_row();
            ui.label("On start");
            ui.vertical(|ui| {
                ui.checkbox(&mut app.settings.connect_on_start, "Connect automatically");
                ui.checkbox(&mut app.settings.start_minimized, "Start minimized to the tray");
            });
            ui.end_row();
            ui.label("Updates");
            ui.checkbox(&mut app.settings.check_updates, "Check for sboxrust and sing-box updates (at start and daily)");
            ui.end_row();
                        ui.label("Close button");
            ui.vertical(|ui| {
                ui.checkbox(&mut app.settings.close_to_tray, "Minimize to the tray instead of quitting");
                if !app.tray_usable() {
                    ui.weak("No system tray is available here, so closing the window quits.");
                }
            });
            ui.end_row();
            ui.label("Data folder");
            ui.horizontal(|ui| {
                ui.monospace(app.data_dir.display().to_string());
                if ui.small_button("Copy").clicked() {
                    ui.ctx().copy_text(app.data_dir.display().to_string());
                }
            });
            ui.end_row();
        });

        section(ui, "Advanced");
        ui.weak("JSON merged into the generated sing-box config (objects merge, arrays are prepended). Example: {\"route\": {\"rules\": [{\"domain\": [\"x.com\"], \"outbound\": \"direct\"}]}}");
        ui.add(
            egui::TextEdit::multiline(&mut app.settings.custom_config)
                .code_editor()
                .desired_rows(6)
                .desired_width(f32::INFINITY),
        );
        if !app.settings.custom_config.trim().is_empty()
            && let Err(e) = serde_json::from_str::<serde_json::Value>(&app.settings.custom_config)
        {
            ui.colored_label(egui::Color32::from_rgb(229, 115, 115), format!("Invalid JSON: {e}"));
        }
        ui.horizontal(|ui| {
            if ui.button("Open generated config").clicked() {
                let p = sbox_core::session::run_dir(&app.data_dir).join("config.json");
                open_path(&p);
            }
            if ui.button("Open data folder").clicked() {
                open_path(&app.data_dir);
            }
        });
        ui.add_space(20.0);
        ui.weak(format!(
            "sboxrust {} · built for sing-box {} · GPL-3.0-or-later",
            env!("CARGO_PKG_VERSION"),
            sbox_core::SING_BOX_VERSION
        ));
        ui.hyperlink_to("github.com/johnay0/sboxrust", "https://github.com/johnay0/sboxrust");
    });
    if app.settings != before {
        let restart = needs_restart(&before, &app.settings);
        if app.settings.core_path != before.core_path {
            app.backend.query_core_version(&app.settings);
        }
        app.settings_changed(restart);
    }
}

pub fn needs_restart(a: &Settings, b: &Settings) -> bool {
    let strip = |s: &Settings| {
        let mut s = s.clone();
        s.theme = Theme::System;
        s.connect_on_start = false;
        s.start_minimized = false;
        s.close_to_tray = false;
        s.tray_hint_shown = false;
        s.check_updates = false;
        s.test_url.clear();
        s.test_timeout_ms = 0;
        s.subscription_user_agent.clear();
        s.sub_via_proxy = false;
        s.last_group = 0;
        s.mode = Default::default();
        s.system_proxy = false;
        s
    };
    strip(a) != strip(b)
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(14.0);
    ui.label(RichText::new(title).heading());
    ui.separator();
}

/// Restarts sboxrust as administrator (Windows). The error says why it didn't (e.g. the UAC prompt was declined).
pub fn restart_elevated(ctx: &egui::Context) -> Result<(), String> {
    let mut args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--connect" && a != "--wait-previous")
        .collect();
    // The new copy waits for this one to exit instead of asking it to show its window.
    args.push("--connect".into());
    args.push("--wait-previous".into());
    match sbox_core::privilege::relaunch_elevated(&args) {
        Ok(()) => {
            crate::app::QUIT_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            Ok(())
        }
        Err(e) => Err(format!("Restarting as administrator failed: {e:#}")),
    }
}

pub fn open_path(p: &std::path::Path) {
    let cmd = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(cmd).arg(p).spawn();
}

/// Where an install or update of the core goes, for button tooltips.
pub fn core_install_hint(app: &crate::app::App) -> String {
    let in_use = app.core_version.as_ref().and_then(|r| r.as_ref().ok());
    match sbox_core::paths::core_update_target(
        in_use.map(|i| i.path.as_path()),
        &app.settings.core_path,
        &app.data_dir,
    ) {
        Some(sbox_core::paths::CoreTarget::Dir(d)) => {
            format!("Download sing-box into {}", d.display())
        }
        Some(sbox_core::paths::CoreTarget::Privileged(d)) => {
            format!(
                "Download sing-box into {} (asks for your password)",
                d.display()
            )
        }
        None => "A custom core path is set; update that core yourself".into(),
    }
}
