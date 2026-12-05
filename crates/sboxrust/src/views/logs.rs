use egui::{Color32, RichText};

use crate::app::App;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut app.log_filter)
                .hint_text("Filter")
                .desired_width(200.0),
        );
        let q = app.log_filter.to_lowercase();
        if ui
            .button("Copy")
            .on_hover_text("Copies the lines shown (the filter applies)")
            .clicked()
        {
            let text: Vec<&str> = app
                .logs
                .iter()
                .filter(|l| q.is_empty() || l.to_lowercase().contains(&q))
                .map(String::as_str)
                .collect();
            ui.ctx().copy_text(text.join("\n"));
        }
        if ui.button("Clear").clicked() {
            app.logs.clear();
        }
        ui.weak(format!("{} lines", app.logs.len()));
    });
    ui.separator();
    let q = app.log_filter.to_lowercase();
    let lines: Vec<&String> = app
        .logs
        .iter()
        .filter(|l| q.is_empty() || l.to_lowercase().contains(&q))
        .collect();
    let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
    egui::ScrollArea::both()
        .stick_to_bottom(true)
        .auto_shrink([false, false])
        .show_rows(ui, row_h, lines.len(), |ui, range| {
            for l in &lines[range] {
                let color = if l.contains("ERROR") || l.contains("FATAL") {
                    Some(Color32::from_rgb(229, 115, 115))
                } else if l.contains("WARN") {
                    Some(Color32::from_rgb(255, 183, 77))
                } else {
                    None
                };
                let mut t = RichText::new(l.as_str()).monospace();
                if let Some(c) = color {
                    t = t.color(c);
                }
                ui.add(egui::Label::new(t).extend());
            }
        });
}
