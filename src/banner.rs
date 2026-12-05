use std::f32::consts::{FRAC_PI_2, TAU};

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub const GALAXY_WIDTH: usize = 30;
pub const GALAXY_HEIGHT: usize = 16;
pub const MARK_HEIGHT: usize = GALAXY_HEIGHT.div_ceil(2);

pub const SPACE_BG: Color = Color::Rgb(11, 14, 20);
const SPACE_RGB: (u8, u8, u8) = (11, 14, 20);
pub const RULE_COLOR: Color = Color::Rgb(44, 50, 68);
pub const TITLE_WHITE: Color = Color::Rgb(244, 247, 255);
pub const SUBTITLE_MUTED: Color = Color::Rgb(148, 160, 184);

// Фирменная многоцветная палитра Antigravity / Gemini
const PALETTE: [(u8, u8, u8); 7] = [
    (255, 148, 48),  // тёплый оранжевый
    (255, 82, 132),  // кораллово-розовый
    (178, 92, 255),  // фиолетовый Gemini
    (66, 133, 255),  // синий Google
    (48, 212, 248),  // звёздный голубой
    (74, 222, 128),  // мятно-зелёный
    (250, 204, 21),  // золотой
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

/// Вычисляет цвет логического пикселя `(col, row)` детализированной 4-рукавной
/// (2 главных + 2 вторичных рукава) наклонной спиральной галактики с плавным медленным вращением.
pub fn galaxy_pixel(col: usize, row: usize, tick: usize) -> Option<Color> {
    let cx = (GALAXY_WIDTH - 1) as f32 / 2.0;
    let cy = (GALAXY_HEIGHT - 1) as f32 / 2.0;

    // Учитываем физические пропорции полублока `▀`/`▄` (~10×9) и лёгкий 3D-наклон диска
    let ux = col as f32 - cx;
    let uy = (row as f32 - cy) * 0.90;
    let tilt: f32 = -0.14;
    let (st, ct) = tilt.sin_cos();
    let rx = ux * ct - uy * st;
    let ry = ux * st + uy * ct;

    let gx = rx / 13.4;
    let gy = ry / 7.2;
    let r = gx.hypot(gy);
    if r > 1.02 {
        return None;
    }

    // Спокойное медленное вращение (~16.8 с на полный оборот при шаге 120 мс)
    let rot = (tick as f32) * 0.045;
    let ang = gy.atan2(gx) - rot;
    let swirl = ang - 4.8 * r.powf(0.88);

    // 2 плотных главных рукава, сужающихся к внешнему краю
    let w1 = 0.5 + 0.5 * (2.0 * swirl).cos();
    let p1 = 2.4 + r * 2.8;
    let main_arm = w1.powf(p1);

    // 2 тонких вторичных рукава внутри тёмных пылевых промежутков
    let w2 = 0.5 + 0.5 * (2.0 * (swirl - FRAC_PI_2)).cos();
    let sec_mask = (1.0 - (r - 0.55).abs() / 0.30).max(0.0);
    let sec_arm = w2.powf(5.2) * 0.62 * sec_mask;

    let core = (-r * r * 17.0).exp();
    let env = if r < 0.72 { 1.0 } else { (1.0 - (r - 0.72) / 0.30).max(0.0) };
    let val = core.max(main_arm.max(sec_arm) * env);

    // Чёткий порог без размытой дымки между рукавами
    if val < 0.31 {
        return None;
    }

    // Звёздные узлы вдоль рукавов, вращающиеся вместе с диском
    let knot = 0.5 + 0.5 * (r * 24.0 + swirl * 3.0).sin();
    let raw_ang = (row as f32 - cy).atan2((col as f32 - cx) * 0.55);
    let hue_t = (raw_ang / TAU + 0.14 + r * 0.25 - rot * 0.03).rem_euclid(1.0);
    let base = sample_palette(hue_t);

    // Квантованная пиксель-арт градация: ядро → гребень рукава → тело → тёмная кромка
    let (cr, cg, cb) = if core > 0.62 {
        lerp_rgb(base, (255, 252, 240), 0.92)
    } else if core > 0.34 {
        lerp_rgb(base, (255, 242, 210), 0.52)
    } else if val > 0.68 {
        let boost = if knot > 0.72 { 0.40 } else { 0.14 };
        lerp_rgb(base, (255, 252, 248), boost)
    } else if val > 0.46 {
        base
    } else {
        lerp_rgb(SPACE_RGB, base, 0.50)
    };
    Some(Color::Rgb(cr, cg, cb))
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
    if allow_tall && width >= 74 {
        11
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
    if !allow_tall || w < 74 {
        let mut spans = vec![
            Span::raw("  "),
            Span::styled("AG-Unlocker", Style::default().fg(TITLE_WHITE).add_modifier(Modifier::BOLD)),
            Span::styled(format!("  v{version}  ·  "), Style::default().fg(SUBTITLE_MUTED)),
        ];
        spans.extend(status_spans);
        return vec![Line::from(spans), thin_rule(w)];
    }

    let mut lines = Vec::with_capacity(11);
    lines.push(Line::from(""));

    for row_idx in 0..MARK_HEIGHT {
        let mut spans = vec![Span::raw("   ")];
        spans.extend(galaxy_row_spans(row_idx, tick));
        match row_idx {
            2 => {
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
            3 => {
                spans.push(Span::raw("     "));
                spans.push(Span::styled(
                    "Снятие клиентской блокировки Google Antigravity",
                    Style::default().fg(SUBTITLE_MUTED),
                ));
            }
            5 => {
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
    fn test_galaxy_core_rotation_and_clean_corners() {
        // Центр галактики всегда светится
        assert!(galaxy_pixel(GALAXY_WIDTH / 2, GALAXY_HEIGHT / 2, 0).is_some());
        // В углах нет фоновых звёзд и артефактов
        assert!(galaxy_pixel(0, 0, 0).is_none());
        assert!(galaxy_pixel(GALAXY_WIDTH - 1, 0, 0).is_none());
        assert!(galaxy_pixel(0, GALAXY_HEIGHT - 1, 0).is_none());
        assert!(galaxy_pixel(GALAXY_WIDTH - 1, GALAXY_HEIGHT - 1, 0).is_none());

        // Медленное вращение меняет пиксели рукавов со временем
        let frame0: Vec<_> = (0..GALAXY_HEIGHT)
            .flat_map(|r| (0..GALAXY_WIDTH).map(move |c| galaxy_pixel(c, r, 0)))
            .collect();
        let frame12: Vec<_> = (0..GALAXY_HEIGHT)
            .flat_map(|r| (0..GALAXY_WIDTH).map(move |c| galaxy_pixel(c, r, 12)))
            .collect();
        assert_ne!(frame0, frame12);
    }

    #[test]
    fn test_header_heights_and_render() {
        assert_eq!(header_height(128, true), 11);
        assert_eq!(header_height(74, true), 11);
        assert_eq!(header_height(50, true), 2);
        assert_eq!(header_height(128, false), 2);

        let lines = render_header(128, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(lines.len(), 11);
        let compact = render_header(50, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(compact.len(), 2);
    }
}
