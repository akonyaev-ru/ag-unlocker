use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub const LOGO_WIDTH: usize = 18;
pub const LOGO_HEIGHT: usize = 12;
pub const MARK_HEIGHT: usize = LOGO_HEIGHT.div_ceil(2);

pub const SPACE_BG: Color = Color::Rgb(11, 14, 20);
pub const RULE_COLOR: Color = Color::Rgb(44, 50, 68);
pub const TITLE_WHITE: Color = Color::Rgb(244, 247, 255);
pub const SUBTITLE_MUTED: Color = Color::Rgb(148, 160, 184);

/// Детализированный пиксель-арт логотип Antigravity (18×12 логических пикселей = 6 строк полублоками).
pub const ANTIGRAVITY_LOGO: [&str; LOGO_HEIGHT] = [
    "........##........",
    "......######......",
    ".....########.....",
    "....##########....",
    "...############...",
    "..######..######..",
    "..#####....#####..",
    ".#####......#####.",
    ".####........####.",
    ".####........####.",
    "####..........####",
    "####..........####",
];

// 3×3 сетка фирменных цветов логотипа Antigravity (как на референсе:
// верх — оранжево-коралловый, левое крыло — жёлто-зелёный -> бирюзово-голубой,
// центр/правое крыло — кораллово-розовый -> фиолетовый -> насыщенный синий).
const GRID_COLORS: [[(u8, u8, u8); 3]; 3] = [
    [(250, 204, 21), (255, 138, 43), (255, 86, 102)],   // верх: жёлтый — оранжевый — коралл
    [(74, 222, 128), (236, 72, 153), (168, 85, 247)],   // середина: зелёный — розовый — фиолетовый
    [(96, 205, 250), (99, 102, 241), (45, 114, 246)],   // низ: голубой — индиго — синий
];

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8
}

fn lerp_rgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    (lerp_u8(a.0, b.0, t), lerp_u8(a.1, b.1, t), lerp_u8(a.2, b.2, t))
}

fn sample_row(row: &[(u8, u8, u8); 3], u: f32) -> (u8, u8, u8) {
    let u = u.clamp(0.0, 1.0);
    if u <= 0.5 {
        lerp_rgb(row[0], row[1], u * 2.0)
    } else {
        lerp_rgb(row[1], row[2], (u - 0.5) * 2.0)
    }
}

/// Вычисляет цвет пикселя логотипа (col, row) с мягким живым световым переливом по фазе `tick`.
pub fn logo_pixel_color(col: usize, row: usize, tick: usize) -> Color {
    let u = (col as f32) / ((LOGO_WIDTH - 1) as f32);
    let v = (row as f32) / ((LOGO_HEIGHT - 1) as f32);

    let base = if v <= 0.5 {
        let a = sample_row(&GRID_COLORS[0], u);
        let b = sample_row(&GRID_COLORS[1], u);
        lerp_rgb(a, b, v * 2.0)
    } else {
        let a = sample_row(&GRID_COLORS[1], u);
        let b = sample_row(&GRID_COLORS[2], u);
        lerp_rgb(a, b, (v - 0.5) * 2.0)
    };

    // Мягкая диагональная световая волна (живой отблеск только внутри логотипа)
    let phase = (tick as f32) * 0.14;
    let wave = ((u * 2.6 - v * 1.8 - phase).sin() * 0.5 + 0.5).powf(3.0);
    let boost = wave * 0.24;
    let r = lerp_u8(base.0, 255, boost);
    let g = lerp_u8(base.1, 255, boost);
    let b = lerp_u8(base.2, 255, boost);
    Color::Rgb(r, g, b)
}

fn logo_row_spans(row_idx: usize, tick: usize) -> Vec<Span<'static>> {
    let top_row = row_idx * 2;
    let bot_row = row_idx * 2 + 1;
    let top_bytes = ANTIGRAVITY_LOGO[top_row].as_bytes();
    let bot_bytes = ANTIGRAVITY_LOGO[bot_row].as_bytes();

    let mut spans = Vec::with_capacity(LOGO_WIDTH);
    for col in 0..LOGO_WIDTH {
        let t_on = top_bytes[col] == b'#';
        let b_on = bot_bytes[col] == b'#';
        let span = match (t_on, b_on) {
            (true, true) => {
                let tc = logo_pixel_color(col, top_row, tick);
                let bc = logo_pixel_color(col, bot_row, tick);
                Span::styled("▀", Style::default().fg(tc).bg(bc))
            }
            (true, false) => {
                let tc = logo_pixel_color(col, top_row, tick);
                Span::styled("▀", Style::default().fg(tc).bg(SPACE_BG))
            }
            (false, true) => {
                let bc = logo_pixel_color(col, bot_row, tick);
                Span::styled("▄", Style::default().fg(bc).bg(SPACE_BG))
            }
            (false, false) => Span::styled(" ", Style::default().bg(SPACE_BG)),
        };
        spans.push(span);
    }
    spans
}

pub fn header_height(width: usize, allow_tall: bool) -> u16 {
    if allow_tall && width >= 62 {
        9
    } else {
        2
    }
}

pub fn thin_rule(width: usize) -> Line<'static> {
    Line::from(Span::styled("─".repeat(width.max(1)), Style::default().fg(RULE_COLOR)))
}

/// Чистая шапка в духе референса: пиксельный логотип Antigravity слева + обычный белый текст AG-Unlocker справа.
pub fn render_header(
    width: usize,
    allow_tall: bool,
    tick: usize,
    version: &str,
    status_spans: Vec<Span<'static>>,
) -> Vec<Line<'static>> {
    let w = width.max(1);
    if !allow_tall || w < 62 {
        let mut spans = vec![
            Span::raw("  "),
            Span::styled("AG-Unlocker", Style::default().fg(TITLE_WHITE).add_modifier(Modifier::BOLD)),
            Span::styled(format!("  v{version}  ·  "), Style::default().fg(SUBTITLE_MUTED)),
        ];
        spans.extend(status_spans);
        return vec![Line::from(spans), thin_rule(w)];
    }

    let mut lines = Vec::with_capacity(9);
    lines.push(Line::from(""));

    for row_idx in 0..MARK_HEIGHT {
        let mut spans = vec![Span::raw("   ")];
        spans.extend(logo_row_spans(row_idx, tick));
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
    fn test_antigravity_logo_dimensions() {
        assert_eq!(ANTIGRAVITY_LOGO.len(), LOGO_HEIGHT);
        for row in ANTIGRAVITY_LOGO {
            assert_eq!(row.len(), LOGO_WIDTH);
        }
    }

    #[test]
    fn test_header_heights_and_render() {
        assert_eq!(header_height(128, true), 9);
        assert_eq!(header_height(62, true), 9);
        assert_eq!(header_height(50, true), 2);
        assert_eq!(header_height(128, false), 2);

        let lines = render_header(128, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(lines.len(), 9);
        let compact = render_header(50, true, 0, "0.4.0", vec![Span::raw("Готов")]);
        assert_eq!(compact.len(), 2);
    }
}
