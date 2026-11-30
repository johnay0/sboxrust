use egui_extras::{Column, TableBuilder};
use sbox_core::util::human_bytes;

use crate::app::{App, Status};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if app.status != Status::Running {
        ui.label("Not connected.");
        return;
    }
    let Some(c) = app.connections.clone() else {
        ui.spinner();
        return;
    };
    let conns = c.connections.unwrap_or_default();
    ui.horizontal(|ui| {
        ui.label(format!(
            "{} connections   total ↑ {}  ↓ {}",
            conns.len(),
            human_bytes(c.upload_total),
            human_bytes(c.download_total)
        ));
        ui.add(
            egui::TextEdit::singleline(&mut app.conn_filter)
                .hint_text("Filter")
                .desired_width(160.0),
        );
        if ui.button("Close all").clicked() {
            app.backend.close_connection(None);
        }
    });
    let q = app.conn_filter.to_lowercase();
    let rows: Vec<_> = conns
        .iter()
        .filter(|c| {
            q.is_empty()
                || c.host().to_lowercase().contains(&q)
                || c.process().to_lowercase().contains(&q)
                || c.rule.to_lowercase().contains(&q)
        })
        .collect();
    let mut close = None;
    TableBuilder::new(ui)
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(160.0).clip(true))
        .column(Column::exact(40.0))
        .column(Column::initial(140.0).resizable(true).clip(true))
        .column(Column::initial(150.0).resizable(true).clip(true))
        .column(Column::initial(110.0).resizable(true).clip(true))
        .column(Column::exact(80.0))
        .column(Column::exact(80.0))
        .column(Column::exact(24.0))
        .header(22.0, |mut h| {
            for t in ["Host", "Net", "Outbound", "Rule", "Process", "↑", "↓", ""] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let c = rows[row.index()];
                row.col(|ui| {
                    ui.add(egui::Label::new(c.host()).truncate());
                });
                row.col(|ui| {
                    ui.label(c.network());
                });
                row.col(|ui| {
                    let chain = c
                        .chains
                        .first()
                        .map(|t| app.profile_name(t))
                        .unwrap_or_default();
                    ui.add(egui::Label::new(chain).truncate());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(egui::RichText::new(&c.rule).weak()).truncate());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(c.process()).truncate());
                });
                row.col(|ui| {
                    ui.label(human_bytes(c.upload));
                });
                row.col(|ui| {
                    ui.label(human_bytes(c.download));
                });
                row.col(|ui| {
                    if ui.small_button("x").on_hover_text("Close").clicked() {
                        close = Some(c.id.clone());
                    }
                });
            });
        });
    if let Some(id) = close {
        app.backend.close_connection(Some(id));
    }
}
