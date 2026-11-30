//! egui's built-in fonts only cover Latin and a few symbols. Profile names are often CJK, Persian, Cyrillic or
//! emoji flags, so system fonts are added as fallbacks when they exist.

use std::sync::Arc;

fn candidates() -> &'static [(&'static str, u32)] {
    if cfg!(windows) {
        &[
            ("C:\\Windows\\Fonts\\segoeui.ttf", 0),
            ("C:\\Windows\\Fonts\\msyh.ttc", 0),
            ("C:\\Windows\\Fonts\\tahoma.ttf", 0),
            ("C:\\Windows\\Fonts\\seguiemj.ttf", 0),
            ("C:\\Windows\\Fonts\\seguisym.ttf", 0),
        ]
    } else if cfg!(target_os = "macos") {
        &[
            ("/System/Library/Fonts/PingFang.ttc", 0),
            ("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", 0),
            ("/System/Library/Fonts/GeezaPro.ttc", 0),
            ("/Library/Fonts/Arial Unicode.ttf", 0),
        ]
    } else {
        &[
            ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
            ("/usr/share/fonts/TTF/DejaVuSans.ttf", 0),
            ("/usr/share/fonts/dejavu/DejaVuSans.ttf", 0),
            ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 0),
            ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 0),
            (
                "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
                0,
            ),
            (
                "/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
                0,
            ),
            ("/usr/share/fonts/noto/NotoSansArabic-Regular.ttf", 0),
            ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
        ]
    }
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut added = 0;
    for (i, (path, index)) in candidates().iter().enumerate() {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let name = format!("system-{i}");
        fonts.font_data.insert(
            name.clone(),
            Arc::new(egui::FontData::from_blob(Arc::new(bytes), *index)),
        );
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts.families.entry(family).or_default().push(name.clone());
        }
        added += 1;
    }
    if added > 0 {
        ctx.set_fonts(fonts);
    }
}
