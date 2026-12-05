use egui::RichText;
use sbox_core::util::{human_bytes, now_secs};

use crate::app::{Action, App, Dialog};

pub fn show(app: &mut App, ui: &mut egui::Ui) -> Vec<Action> {
    let mut actions = Vec::new();
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.heading("Groups");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .small_button("⟳")
                .on_hover_text("Update all subscriptions")
                .clicked()
            {
                for g in app.store.groups.iter().filter(|g| !g.url.is_empty()) {
                    actions.push(Action::UpdateGroup(g.id));
                }
            }
            if ui
                .small_button("+")
                .on_hover_text("Add subscription")
                .clicked()
            {
                app.dialog = Some(Dialog::Subscription {
                    id: None,
                    name: String::new(),
                    url: String::new(),
                    hours: crate::app::DEFAULT_SUB_HOURS,
                    user_agent: String::new(),
                });
            }
        });
    });
    ui.separator();
    egui::ScrollArea::vertical().show(ui, |ui| {
        for g in &app.store.groups {
            let count = app.store.in_group(g.id).count();
            let updating = app.updating_groups.contains(&g.id);
            let mut text = format!("{}  ({count})", g.name);
            if updating {
                text.push_str("  ⟳");
            }
            let running_here = app
                .running_profile
                .and_then(|id| app.store.profile(id))
                .is_some_and(|p| p.group == g.id);
            let mut rt = RichText::new(text);
            if running_here {
                rt = rt.strong();
            }
            let r = ui.selectable_label(app.group == g.id, rt);
            let r = if g.url.is_empty() {
                r
            } else {
                r.on_hover_ui(|ui| {
                    ui.label(&g.url);
                    if let Some(i) = &g.info {
                        let used = i.upload + i.download;
                        if i.total > 0 {
                            ui.label(format!(
                                "Used {} of {}",
                                human_bytes(used),
                                human_bytes(i.total)
                            ));
                        } else {
                            ui.label(format!("Used {}", human_bytes(used)));
                        }
                        if i.expire > 0 {
                            let days = (i.expire as i64 - now_secs() as i64) / 86400;
                            ui.label(if days >= 0 {
                                format!("Expires in {days} days")
                            } else {
                                "Expired".into()
                            });
                        }
                    }
                    if g.updated_at > 0 {
                        let mins = now_secs().saturating_sub(g.updated_at) / 60;
                        ui.weak(format!("Updated {} ago", ago(mins)));
                    }
                })
            };
            if r.clicked() {
                actions.push(Action::SelectGroup(g.id));
            }
            if let Some(i) = g.info.as_ref().filter(|i| i.total > 0) {
                let frac = ((i.upload + i.download) as f32 / i.total as f32).clamp(0.0, 1.0);
                ui.add(egui::ProgressBar::new(frac).desired_height(3.0));
            }
            r.context_menu(|ui| {
                if !g.url.is_empty() {
                    if ui.button("Update").clicked() {
                        actions.push(Action::UpdateGroup(g.id));
                        ui.close();
                    }
                    if ui.button("Copy URL").clicked() {
                        ui.ctx().copy_text(g.url.clone());
                        ui.close();
                    }
                }
                if ui.button("Edit…").clicked() {
                    actions.push(Action::EditGroup(g.id));
                    ui.close();
                }
                if ui.button("Test all").clicked() {
                    actions.push(Action::Test(
                        app.store.in_group(g.id).map(|p| p.id).collect(),
                    ));
                    ui.close();
                }
                if g.id != sbox_core::model::DEFAULT_GROUP && ui.button("Delete group").clicked() {
                    actions.push(Action::DeleteGroup(g.id));
                    ui.close();
                }
            });
        }
    });
    actions
}

fn ago(mins: u64) -> String {
    match mins {
        0 => "just now".into(),
        m if m < 60 => format!("{m} min"),
        m if m < 60 * 48 => format!("{} h", m / 60),
        m => format!("{} days", m / 1440),
    }
}
