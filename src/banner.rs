use std::f32::consts::TAU;

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub const GALAXY_WIDTH: usize = 22;
pub const GALAXY_HEIGHT: usize = 14;
pub const MARK_HEIGHT: usize = GALAXY_HEIGHT.div_ceil(2);

pub const SPACE_BG: Color = Color::Rgb(11, 14, 20);
const SPACE_RGB: (u8, u8, u8) = (11, 14, 20);
pub const RULE_COLOR: Color = Color::Rgb(44, 50, 68);
pub const TITLE_WHITE: Color = Color::Rgb(244, 247, 255);
pub const SUBTITLE_MUTED: Color = Color::Rgb(148, 160, 184);

// Фирменная многоцветная палитра Antigravity / Gemini
const PALETTE: [(u8, u8, u8); 7] = [
    (255, 148, 48),  // тёплый оранжевый
    (255, 86, 128),  // кораллово-розовый
    (178, 92, 255),  // фиолетовый Gemini
    (58, 128, 255),  // насыщенный синий
    (56, 210, 245),  // звёздный голубой
    (74, 222, 128),  // мятно-зелёный
    (250, 204, 21),  // золотой
];

// Мерцающие одиночные звёзды по краям галактики: (col, row, phase)
const STARS: [(usize, usize, f32); 6] = [
    (1, 1, 0.0),
    (20, 1, 1.7),
    (1, 12, 3.1),
    (20, 12, 4.6),
    (0, 6, 2.3),
    (21, 7, 5.4),
];

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8
}

fn lerp_rgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let t = t.clamp(0.0, 1.0);
    (lerp_u8(a.0, b.0, t), lerp_u8(a.1, b.1, t), lerp_u8(a.2, b.2, t))
}

fn sample_palette(t: f32) -> (u8, u8, u8) {
    let wrapped = t.rem_euclid(1.0);
    let n = PALETTE.len();
    let scaled = wrapped * n as f32;
    let i = (scaled.floor() as usize) % n;
    let j = (i + 1) % n;
    lerp_rgb(PALETTE[i], PALETTE[j], scaled - scaled.floor())
}

/// Вычисляет цвет логического пикселя `(col, row)` вращающейся 3-рукавной спиральной галактики.
pub fn galaxy_pixel(col: usize, row: usize, tick: usize) -> Option<Color> {
    let cx = (GALAXY_WIDTH - 1) as f32 / 2.0;
    let cy = (GALAXY_HEIGHT - 1) as f32 / 2.0;
    let dx = (col as f32 - cx) / 8.8;
    let dy = (row as f32 - cy) / 6.3;
    let r = dx.hypot(dy);
    let rot = (tick as f32) * 0.18;

    if r <= 1.08 {
        let raw_ang = dy.atan2(dx);
        let ang = raw_ang - rot;
        let swirl = ang - r * 3.8;
        let arm = 0.5 + 0.5 * (3.0 * swirl).cos();
        let arm_sharp = arm.powf(2.2);
        let disk = (-r * r * 3.0).exp();
        let radial_fade = (1.0 - ((r - 0.68) / 0.40).max(0.0)).max(0.0);
        let intensity = disk * 0.62 + arm_sharp * 0.85 * radial_fade;
        let core = (-r * r * 18.0).exp();

        if intensity > 0.16 || core > 0.25 {
            let hue_t = (raw_ang / TAU + 0.22 + r * 0.25 - rot * 0.06).rem_euclid(1.0);
            let base = sample_palette(hue_t);
            let lit = lerp_rgb(base, (255, 248, 232), (core * 0.92 + arm_sharp * disk * 0.28).min(1.0));
            let alpha = (intensity * 1.15 + core).min(1.0);
            let (cr, cg, cb) = lerp_rgb(SPACE_RGB, lit, alpha);
            return Some(Color::Rgb(cr, cg, cb));
        }
    }

    for (sc, sr, ph) in STARS {
        if col == sc && row == sr {
            let tw = 0.25 + 0.70 * (0.5 + 0.5 * ((tick as f32) * 0.28 + ph).sin());
            let (cr, cg, cb) = lerp_rgb(SPACE_RGB, (205, 222, 255), tw);
            return Some(Color::Rgb(cr, cg, cb));
        }
    }
    None
}

fn galaxy_row_spans(row_idx: usize, tick: usize) -> Vec<Span<'static>> {
    let top_row = row_idx * 2;
    let bot_row = row_idx * 2 + 1;
    let mut spans = Vec::with_capacity(GALAXY_WIDTH);

    for col in 0..GALAXY_WIDTH {
        let top = galaxy_pixel(col, top_row, tick);
        let bot = galaxy_pixel(col, bot_row, tick);
        let span = match (top, bot) {
            (Some(tc), Some(bc)) => Span::styled("▀", Style::default().fg(tc).bg(bc)),
            (Some(tc), None) => Span::styled("▀", Style::default().fg(tc).bg(SPACE_BG)),
            (None, Some(bc)) => Span::styled("▄", Style::default().fg(bc).bg(SPACE_BG)),
            (None, None) => Span::styled(" ", Style::default().bg(SPACE_BG)),
        };
        spans.push(span);
    }
    spans
}

pub fn header_height(width: usize, allow_tall: bool) -> u16 {
    if allow_tall && width >= 66 {
        10
    } else {
        2
    }
}

pub fn thin_rule(width: usize) -> Line<'static> {
    Line::from(Span::styled("─".repeat(width.max(1)), Style::default().fg(RULE_COLOR)))
}

/// Чистая шапка: вращающаяся пиксельная галактика слева + обычный белый заголовок `AG-Unlocker` справа.
pub fn render_header(
    width: usize,
    allow_tall: bool,
    tick: usize,
    version: &str,
    status_spans: Vec<Span<'static>>,
) -> Vec<Line<'static>> {
    let w = width.max(1);
    if !allow_tall || w < 66 {
        let mut spans = vec![
            Span::raw("  "),
            Span::styled("AG-Unlocker", Style::default().fg(TITLE_WHITE).add_modifier(Modifier::BOLD)),
            Span::styled(format!("  v{version}  ·  "), Style::default().fg(SUBTITLE_MUTED)),
        ];
        spans.extend(status_spans);
        return vec![Line::from(spans), thin_rule(w)];
    }

    let mut lines = Vec::with_capacity(10);
    lines.push(Line::from(""));

    for row_idx in 0..MARK_HEIGHT {
        let mut spans = vec![Span::raw("   ")];
        spans.extend(galaxy_row_spans(row_idx, tick));
        match row_idx {
            1 => {
                spans.push(Span::raw("     "));
                spans.push(Span::styled(
                    "AG-Unlocker",
                    Style::default().fg(TITLE_WHITE).add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::styled(
                    format!("   v{version}"),
                    Style::default().fg(SUBTITLE_MUTED),
                ));
            }
            2 => {
                spans.push(Span::raw("     "));
                spans.push(Span::styled(
                    "Снятие клиентской блокировки Google Antigravity",
                    Style::default().fg(SUBTITLE_MUTED),
                ));
            }
            4 => {
                spans.push(Span::raw("     "));
                spans.extend(status_spans.clone());
            }
            _ => {}
        }
        lines.push(Line::from(spans));
    }

    lines.push(Line::from(""));
    lines.push(thin_rule(w));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_galaxy_core_and_rotation() {
        // Центр галактики всегда светится
        assert!(galaxy_pixel(GALAXY_WIDTH / 2, GALAXY_HEIGHT / 2, 0).is_some());
        // Вращение меняет пиксели рукавов со временем
        let frame0: Vec<_> = (0..GALAXY_HEIGHT)
            .flat_map(|r| (0..GALAXY_WIDTH).map(move |c| galaxy_pixel(c, r, 0)))
            .collect();
        let frame8: Vec<_> = (0..GALAXY_HEIGHT)
            .flat_map(|r| (0..GALAXY_WIDTH).map(move |c| galaxy_pixel(c, r, 8)))
            .collect();
        assert_ne!(frame0, frame8);
    }

    #[test]
    fn test_header_heights_and_render() {
        assert_eq!(header_height(128, true), 10);
        assert_eq!(header_height(66, true), 10);
        assert_eq!(header_height(50, true), 2);
        assert_eq!(header_height(128, false), 2);

        let lines = render_header(128, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(lines.len(), 10);
        let compact = render_header(50, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(compact.len(), 2);
    }
}
