use std::f32::consts::TAU;

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub const GALAXY_WIDTH: usize = 24;
pub const GALAXY_HEIGHT: usize = 16;
pub const MARK_HEIGHT: usize = GALAXY_HEIGHT.div_ceil(2);
const MARK_GAP: usize = 5;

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

/// Плоский бесшовный пиксельный логотип `AG-Unlocker` (8 логических строк = 4 строки терминала, 72 колонки).
/// Рисуется сплошным фоном `" "` и полублоками `▀`/`▄` — без теней и без чёрных полос между символами.
const WORDMARK_HEIGHT: usize = 8;
const WORDMARK_ROWS: usize = WORDMARK_HEIGHT / 2;
pub const WORDMARK_WIDTH: usize = 72;
const WORDMARK: [&str; WORDMARK_HEIGHT] = [
    "..###....#####.......##...##........##...............##.................",
    ".##.##..##...##......##...##........##...............##.................",
    "##...##.##...........##...##.##.##..##..####...#####.##..##..####..##.##",
    "##...##.##..###......##...##.###.##.##.##..##.##.....##.##..##..##.###..",
    "#######.##...##.####.##...##.##..##.##.##..##.##.....####...######.##...",
    "##...##.##...##......##...##.##..##.##.##..##.##.....##.##..##.....##...",
    "##...##.##...##......##...##.##..##.##.##..##.##.....##..##.##..##.##...",
    "##...##..#####........#####..##..##.##..####...#####.##..##..####..##...",
];
const FULL_WIDTH: usize = GALAXY_WIDTH + MARK_GAP + WORDMARK_WIDTH;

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

/// Вычисляет цвет логического пикселя `(col, row)` чёткой 3-рукавной спиральной галактики
/// без фоновых звёзд и размытой дымки, с плавным медленным вращением.
pub fn galaxy_pixel(col: usize, row: usize, tick: usize) -> Option<Color> {
    let cx = (GALAXY_WIDTH - 1) as f32 / 2.0;
    let cy = (GALAXY_HEIGHT - 1) as f32 / 2.0;

    // Учитываем пропорции полублока `▀`/`▄` (~10×9) и лёгкий наклон диска
    let ux = col as f32 - cx;
    let uy = (row as f32 - cy) * 0.90;
    let tilt: f32 = -0.08;
    let (st, ct) = tilt.sin_cos();
    let rx = ux * ct - uy * st;
    let ry = ux * st + uy * ct;

    let gx = rx / 9.0;
    let gy = ry / 7.2;
    let r = gx.hypot(gy);
    if r > 1.03 {
        return None;
    }

    // Спокойное медленное вращение (~16.8 с на полный оборот при шаге 120 мс)
    let rot = (tick as f32) * 0.045;
    let ang = gy.atan2(gx) - rot;
    let swirl = ang - 3.9 * r.powf(0.88);

    // 3 чётких симметричных спиральных рукава, плотных в основе и плавно сужающихся к краю
    let wave = 0.5 + 0.5 * (3.0 * swirl).cos();
    let power = 1.25 + r * 1.35;
    let arm = wave.powf(power);

    let core = (-r * r * 18.0).exp();
    let env = if r < 0.72 { 1.0 } else { (1.0 - (r - 0.72) / 0.31).max(0.0) };
    let val = core.max(arm * env);

    // Чёткий порог без размытой дымки между рукавами
    if val < 0.27 {
        return None;
    }

    // Цвет и звёздные узлы вращаются вместе с рукавами галактики
    let knot = 0.5 + 0.5 * (r * 22.0 + swirl * 3.0).sin();
    let hue_t = (ang / TAU + 0.12 + r * 0.25).rem_euclid(1.0);
    let base = sample_palette(hue_t);

    // Квантованная пиксель-арт градация: ядро → гребень рукава → тело → тёмная кромка
    let (cr, cg, cb) = if core > 0.64 {
        lerp_rgb(base, (255, 252, 240), 0.92)
    } else if core > 0.35 {
        lerp_rgb(base, (255, 242, 212), 0.52)
    } else if val > 0.64 {
        let boost = if knot > 0.74 { 0.34 } else { 0.14 };
        lerp_rgb(base, (255, 252, 248), boost)
    } else if val > 0.42 {
        base
    } else {
        lerp_rgb(SPACE_RGB, base, 0.52)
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
            (Some(tc), Some(bc)) if tc == bc => Span::styled(" ", Style::default().bg(tc)),
            (Some(tc), Some(bc)) => Span::styled("▀", Style::default().fg(tc).bg(bc)),
            (Some(tc), None) => Span::styled("▀", Style::default().fg(tc).bg(SPACE_BG)),
            (None, Some(bc)) => Span::styled("▄", Style::default().fg(bc).bg(SPACE_BG)),
            (None, None) => Span::styled(" ", Style::default().bg(SPACE_BG)),
        };
        spans.push(span);
    }
    spans
}

fn wordmark_row_spans(wm_row: usize, phase: f32) -> Vec<Span<'static>> {
    let top_bytes = WORDMARK[wm_row * 2].as_bytes();
    let bot_bytes = WORDMARK[wm_row * 2 + 1].as_bytes();
    let mut spans = Vec::with_capacity(WORDMARK_WIDTH);

    for col in 0..WORDMARK_WIDTH {
        let top = top_bytes[col] == b'#';
        let bot = bot_bytes[col] == b'#';
        if !top && !bot {
            spans.push(Span::styled(" ", Style::default().bg(SPACE_BG)));
            continue;
        }
        let t = 0.02 + (col as f32) / (WORDMARK_WIDTH as f32) * 0.86 - phase;
        let (r, g, b) = sample_palette(t);
        let color = Color::Rgb(r, g, b);
        let span = match (top, bot) {
            // Сплошной фон ячейки даёт идеально ровную заливку без полос в любом терминале
            (true, true) => Span::styled(" ", Style::default().bg(color)),
            (true, false) => Span::styled("▀", Style::default().fg(color).bg(SPACE_BG)),
            (false, true) => Span::styled("▄", Style::default().fg(color).bg(SPACE_BG)),
            (false, false) => unreachable!(),
        };
        spans.push(span);
    }
    spans
}

fn gradient_inline_title(phase: f32) -> Vec<Span<'static>> {
    let title = "AG-Unlocker";
    let n = title.chars().count().max(1) as f32;
    title
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            let (r, g, b) = sample_palette(0.02 + (i as f32) / n * 0.85 - phase);
            Span::styled(
                ch.to_string(),
                Style::default().fg(Color::Rgb(r, g, b)).add_modifier(Modifier::BOLD),
            )
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderMode {
    FullGalaxyAndWordmark,
    GalaxyAndText,
    Compact,
}

fn pick_mode(width: usize, allow_tall: bool) -> HeaderMode {
    if !allow_tall {
        return HeaderMode::Compact;
    }
    if width >= FULL_WIDTH + 6 {
        HeaderMode::FullGalaxyAndWordmark
    } else if width >= 68 {
        HeaderMode::GalaxyAndText
    } else {
        HeaderMode::Compact
    }
}

pub fn header_height(width: usize, allow_tall: bool) -> u16 {
    match pick_mode(width, allow_tall) {
        HeaderMode::FullGalaxyAndWordmark | HeaderMode::GalaxyAndText => 11,
        HeaderMode::Compact => 2,
    }
}

pub fn thin_rule(width: usize) -> Line<'static> {
    Line::from(Span::styled("─".repeat(width.max(1)), Style::default().fg(RULE_COLOR)))
}

/// Чистая шапка: вращающаяся 3-рукавная галактика слева + плоский градиентный `AG-Unlocker` справа.
pub fn render_header(
    width: usize,
    allow_tall: bool,
    tick: usize,
    version: &str,
    status_spans: Vec<Span<'static>>,
) -> Vec<Line<'static>> {
    let w = width.max(1);
    let phase = (tick as f32) * 0.008;
    let mode = pick_mode(w, allow_tall);

    if mode == HeaderMode::Compact {
        let mut spans = vec![Span::raw("  ")];
        spans.extend(gradient_inline_title(phase));
        spans.push(Span::styled(format!("  v{version}  ·  "), Style::default().fg(SUBTITLE_MUTED)));
        spans.extend(status_spans);
        return vec![Line::from(spans), thin_rule(w)];
    }

    let mut lines = Vec::with_capacity(11);
    lines.push(Line::from(""));

    match mode {
        HeaderMode::FullGalaxyAndWordmark => {
            let left_pad = "    ";
            let gap = " ".repeat(MARK_GAP);
            for row_idx in 0..MARK_HEIGHT {
                let mut spans = vec![Span::raw(left_pad)];
                spans.extend(galaxy_row_spans(row_idx, tick));
                if (1..=WORDMARK_ROWS).contains(&row_idx) {
                    spans.push(Span::raw(gap.clone()));
                    spans.extend(wordmark_row_spans(row_idx - 1, phase));
                } else if row_idx == 6 {
                    spans.push(Span::raw(gap.clone()));
                    spans.push(Span::styled(
                        "Снятие клиентской блокировки Google Antigravity",
                        Style::default().fg(SUBTITLE_MUTED),
                    ));
                    spans.push(Span::styled(
                        format!("   ·   v{version}"),
                        Style::default().fg(TITLE_WHITE),
                    ));
                } else if row_idx == 7 {
                    spans.push(Span::raw(gap.clone()));
                    spans.extend(status_spans.clone());
                }
                lines.push(Line::from(spans));
            }
        }
        HeaderMode::GalaxyAndText => {
            for row_idx in 0..MARK_HEIGHT {
                let mut spans = vec![Span::raw("   ")];
                spans.extend(galaxy_row_spans(row_idx, tick));
                match row_idx {
                    2 => {
                        spans.push(Span::raw("    "));
                        spans.extend(gradient_inline_title(phase));
                        spans.push(Span::styled(
                            format!("   v{version}"),
                            Style::default().fg(SUBTITLE_MUTED),
                        ));
                    }
                    3 => {
                        spans.push(Span::raw("    "));
                        spans.push(Span::styled(
                            "Снятие клиентской блокировки Google Antigravity",
                            Style::default().fg(SUBTITLE_MUTED),
                        ));
                    }
                    5 => {
                        spans.push(Span::raw("    "));
                        spans.extend(status_spans.clone());
                    }
                    _ => {}
                }
                lines.push(Line::from(spans));
            }
        }
        HeaderMode::Compact => unreachable!(),
    }

    lines.push(Line::from(""));
    lines.push(thin_rule(w));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wordmark_dimensions_and_galaxy() {
        for row in WORDMARK {
            assert_eq!(row.len(), WORDMARK_WIDTH);
        }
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
        assert_eq!(header_height(90, true), 11);
        assert_eq!(header_height(68, true), 11);
        assert_eq!(header_height(50, true), 2);
        assert_eq!(header_height(128, false), 2);

        let full = render_header(128, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(full.len(), 11);
        let mid = render_header(90, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(mid.len(), 11);
        let compact = render_header(50, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(compact.len(), 2);
    }
}
