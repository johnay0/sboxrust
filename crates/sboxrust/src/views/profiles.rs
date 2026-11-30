use egui::{Color32, RichText};
use egui_extras::{Column, TableBuilder};
use sbox_core::model::Profile;

use crate::app::{Action, App, Dialog, SortBy, Status};

pub fn latency_color(ms: i64) -> Color32 {
    match ms {
        m if m < 0 => Color32::from_rgb(229, 115, 115),
        m if m < 300 => Color32::from_rgb(102, 187, 106),
        m if m < 800 => Color32::from_rgb(255, 183, 77),
        _ => Color32::from_rgb(239, 108, 0),
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) -> Vec<Action> {
    let mut actions = Vec::new();
    let group_ids: Vec<u64> = app.store.in_group(app.group).map(|p| p.id).collect();
    ui.horizontal_wrapped(|ui| {
        if ui
            .button("Paste")
            .on_hover_text("Import links, a subscription URL or config from the clipboard (Ctrl+V)")
            .clicked()
        {
            app.import_clipboard();
        }
        if ui.button("Import…").clicked() {
            app.dialog = Some(Dialog::Import {
                text: String::new(),
            });
        }
        if ui
            .button("New…")
            .on_hover_text("Write a sing-box outbound by hand")
            .clicked()
        {
            app.dialog = Some(Dialog::EditProfile {
                id: None,
                name: "New profile".into(),
                json: TEMPLATE.into(),
                extra: String::new(),
                error: String::new(),
            });
        }
        ui.separator();
        let testing = !app.testing.is_empty();
        if ui
            .add_enabled(
                !testing && !group_ids.is_empty(),
                egui::Button::new(if testing {
                    "Testing…"
                } else {
                    "⚡ Test all"
                }),
            )
            .clicked()
        {
            actions.push(Action::Test(group_ids.clone()));
        }
        egui::ComboBox::from_id_salt("sort")
            .selected_text(match app.sort {
                SortBy::None => "Order: added",
                SortBy::Name => "Order: name",
                SortBy::Latency => "Order: latency",
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut app.sort, SortBy::None, "Added");
                ui.selectable_value(&mut app.sort, SortBy::Name, "Name");
                ui.selectable_value(&mut app.sort, SortBy::Latency, "Latency");
            });
        ui.add(
            egui::TextEdit::singleline(&mut app.search)
                .hint_text("Filter")
                .desired_width(160.0),
        );
        if !app.highlight.is_empty() {
            ui.separator();
            let sel: Vec<u64> = app.highlight.iter().copied().collect();
            ui.label(format!("{} selected", sel.len()));
            if ui.small_button("Test").clicked() {
                actions.push(Action::Test(sel.clone()));
            }
            if ui.small_button("Delete").clicked() {
                actions.push(Action::Delete(sel));
            }
        }
    });
    ui.add_space(4.0);

    let q = app.search.to_lowercase();
    let mut rows: Vec<&Profile> = app
        .store
        .in_group(app.group)
        .filter(|p| {
            q.is_empty()
                || p.name.to_lowercase().contains(&q)
                || p.address().to_lowercase().contains(&q)
                || p.kind().contains(&q)
        })
        .collect();
    match app.sort {
        SortBy::None => {}
        SortBy::Name => rows.sort_by_key(|p| p.name.to_lowercase()),
        SortBy::Latency => rows.sort_by_key(|p| match p.latency {
            Some(l) if l >= 0 => l,
            Some(_) => i64::MAX - 1,
            None => i64::MAX,
        }),
    }

    if rows.is_empty() {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("No profiles here yet").size(18.0));
            ui.add_space(8.0);
            ui.label(
                "Copy a share link (vless://, vmess://, trojan://, ss://, hy2://, tuic://, …),",
            );
            ui.label(
                "a subscription URL, Clash YAML or sing-box JSON, then press Ctrl+V or Paste.",
            );
        });
        return actions;
    }

    let groups: Vec<(u64, String)> = app
        .store
        .groups
        .iter()
        .filter(|g| g.url.is_empty())
        .map(|g| (g.id, g.name.clone()))
        .collect();
    let selected = app.store.selected;
    let running = app
        .running_profile
        .filter(|_| app.status == Status::Running);
    let shift = ui.input(|i| i.modifiers.command || i.modifiers.shift);
    TableBuilder::new(ui)
        .striped(true)
        .sense(egui::Sense::click())
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::exact(18.0))
        .column(Column::remainder().at_least(140.0).clip(true))
        .column(Column::initial(90.0).resizable(true))
        .column(Column::initial(190.0).resizable(true).clip(true))
        .column(Column::initial(110.0).resizable(true).clip(true))
        .column(Column::exact(80.0))
        .header(22.0, |mut h| {
            for t in ["", "Name", "Type", "Address", "Transport", "Latency"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(26.0, rows.len(), |mut row| {
                let p = rows[row.index()];
                row.set_selected(app.highlight.contains(&p.id));
                row.col(|ui| {
                    if running == Some(p.id) {
                        ui.colored_label(Color32::from_rgb(76, 175, 80), "●")
                            .on_hover_text("Active");
                    } else if selected == Some(p.id) {
                        ui.weak("○").on_hover_text("Selected");
                    }
                });
                row.col(|ui| {
                    let mut t = RichText::new(&p.name);
                    if selected == Some(p.id) {
                        t = t.strong();
                    }
                    ui.add(egui::Label::new(t).truncate().selectable(false));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(p.kind()).selectable(false));
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(p.address()).weak())
                            .truncate()
                            .selectable(false),
                    );
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(p.summary()).weak())
                            .truncate()
                            .selectable(false),
                    );
                });
                row.col(|ui| {
                    if app.testing.contains(&p.id) {
                        ui.spinner();
                    } else if let Some(l) = p.latency {
                        let text = if l < 0 {
                            "fail".to_owned()
                        } else {
                            format!("{l} ms")
                        };
                        let r = ui.add(
                            egui::Label::new(RichText::new(text).color(latency_color(l)))
                                .selectable(false),
                        );
                        if let Some(e) = app.latency_err.get(&p.id) {
                            r.on_hover_text(e);
                        }
                    }
                });
                let r = row.response();
                if r.double_clicked() {
                    actions.push(Action::Activate(p.id));
                } else if r.clicked() {
                    if shift {
                        // Ctrl/Shift-click toggles the row in the multi-selection.
                        let mut set = app.highlight.clone();
                        if !set.remove(&p.id) {
                            set.insert(p.id);
                        }
                        actions.push(Action::SetHighlight(set));
                    } else {
                        actions.push(Action::Select(p.id));
                    }
                }
                r.context_menu(|ui| {
                    let label = if app.status == Status::Running {
                        "Use this profile"
                    } else {
                        "Connect"
                    };
                    if ui.button(label).clicked() {
                        actions.push(Action::Activate(p.id));
                        ui.close();
                    }
                    if ui.button("Test latency").clicked() {
                        actions.push(Action::Test(vec![p.id]));
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Edit…").clicked() {
                        actions.push(Action::Edit(p.id));
                        ui.close();
                    }
                    if ui.button("Duplicate").clicked() {
                        actions.push(Action::Duplicate(p.id));
                        ui.close();
                    }
                    if ui.button("Copy share link").clicked() {
                        actions.push(Action::CopyLink(p.id));
                        ui.close();
                    }
                    if ui.button("Show QR code").clicked() {
                        actions.push(Action::ShowQr(p.id));
                        ui.close();
                    }
                    if ui.button("Copy outbound JSON").clicked() {
                        ui.ctx().copy_text(
                            serde_json::to_string_pretty(&p.outbound).unwrap_or_default(),
                        );
                        ui.close();
                    }
                    if groups.len() > 1 {
                        ui.menu_button("Move to group", |ui| {
                            for (gid, name) in &groups {
                                if *gid != p.group && ui.button(name).clicked() {
                                    let mut ids: Vec<u64> = app.highlight.iter().copied().collect();
                                    if !ids.contains(&p.id) {
                                        ids = vec![p.id];
                                    }
                                    actions.push(Action::MoveTo(ids, *gid));
                                    ui.close();
                                }
                            }
                        });
                    }
                    ui.separator();
                    if ui.button("Delete").clicked() {
                        let mut ids: Vec<u64> = app.highlight.iter().copied().collect();
                        if !ids.contains(&p.id) {
                            ids = vec![p.id];
                        }
                        actions.push(Action::Delete(ids));
                        ui.close();
                    }
                });
            });
        });
    actions
}

const TEMPLATE: &str = r#"{
  "type": "vless",
  "server": "example.com",
  "server_port": 443,
  "uuid": "00000000-0000-0000-0000-000000000000",
  "flow": "xtls-rprx-vision",
  "tls": {
    "enabled": true,
    "server_name": "example.com",
    "utls": { "enabled": true, "fingerprint": "chrome" }
  }
}"#;
