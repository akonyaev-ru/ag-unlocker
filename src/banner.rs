use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

pub const EYE_WIDTH: usize = 22;
pub const EYE_HEIGHT: usize = 12;
pub const MARK_HEIGHT: usize = EYE_HEIGHT.div_ceil(2);
pub const MARK_GAP: usize = 3;

/// Матрица глаза из Hunter CLI (22×12, рисуется полублоками █/▀/▄ в 6 строк).
pub const EYE_LOGO: [&str; EYE_HEIGHT] = [
    "........######........",
    "......##########......",
    "....##############....",
    "..####.########.####..",
    ".###..##########..###.",
    ".#....#####..###....#.",
    "#.....######.###.....#",
    "......##########......",
    ".......########.......",
    "....#....####....#....",
    "......#........#......",
    "........######........",
];

/// Три кадра моргания: веки сходятся, смыкаются и расходятся обратно.
pub const EYE_BLINK: [[&str; EYE_HEIGHT]; 3] = [
    [
        "......................",
        "......................",
        "........######........",
        "....##############....",
        ".####################.",
        "##....######.###....##",
        "......##########......",
        "....#.#..####..#.#....",
        "........######........",
        "......................",
        "......................",
        "......................",
    ],
    [
        "......................",
        "......................",
        "......................",
        "......................",
        "######################",
        "......................",
        "......................",
        "......................",
        "......................",
        "......................",
        "......................",
        "......................",
    ],
    [
        "......................",
        "......................",
        "........######........",
        "....##############....",
        ".####################.",
        "##....######.###....##",
        "......##########......",
        "....#.#..####..#.#....",
        "........######........",
        "......................",
        "......................",
        "......................",
    ],
];

/// Полный логотип AG-UNLOCKER (6 строк × 91 символ, в стиле ANSI Shadow как Hunter CLI).
pub const BIG: [&str; 6] = [
    " █████╗  ██████╗       ██╗   ██╗███╗   ██╗██╗      ██████╗  ██████╗██╗  ██╗███████╗██████╗ ",
    "██╔══██╗██╔════╝       ██║   ██║████╗  ██║██║     ██╔═══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗",
    "███████║██║  ███╗█████╗██║   ██║██╔██╗ ██║██║     ██║   ██║██║     █████╔╝ █████╗  ██████╔╝",
    "██╔══██║██║   ██║╚════╝██║   ██║██║╚██╗██║██║     ██║   ██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗",
    "██║  ██║╚██████╔╝      ╚██████╔╝██║ ╚████║███████╗╚██████╔╝╚██████╗██║  ██╗███████╗██║  ██║",
    "╚═╝  ╚═╝ ╚═════╝        ╚═════╝ ╚═╝  ╚═══╝╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝",
];

/// Укороченный логотип для средних окон (6 строк × 68 символов).
pub const MID: [&str; 6] = [
    "██╗   ██╗███╗   ██╗██╗      ██████╗  ██████╗██╗  ██╗███████╗██████╗ ",
    "██║   ██║████╗  ██║██║     ██╔═══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗",
    "██║   ██║██╔██╗ ██║██║     ██║   ██║██║     █████╔╝ █████╗  ██████╔╝",
    "██║   ██║██║╚██╗██║██║     ██║   ██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗",
    "╚██████╔╝██║ ╚████║███████╗╚██████╔╝╚██████╗██║  ██╗███████╗██║  ██║",
    " ╚═════╝ ╚═╝  ╚═══╝╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝",
];

pub const BIG_WIDTH: usize = 91;
pub const MID_WIDTH: usize = 68;
pub const FULL_WIDTH: usize = EYE_WIDTH + MARK_GAP + BIG_WIDTH;

/// Период моргания (~10 с при 8–9 кадрах/с). Моргание в конце периода, чтобы кадр 0 был открытым.
pub const BLINK_PERIOD: usize = 82;
pub const BLINK_START: usize = BLINK_PERIOD - EYE_BLINK.len();

const GEMINI_STOPS: [(u8, u8, u8); 5] = [
    (66, 133, 244),  // синий Gemini (#4285F4)
    (123, 97, 255),  // индиго (#7B61FF)
    (168, 85, 247),  // фиолетовый (#A855F7)
    (236, 72, 153),  // розовая звезда (#EC4899)
    (96, 213, 250),  // звёздный голубой (#60D5FA)
];

const STAR_MUTED: Color = Color::Rgb(132, 140, 170);

pub fn gemini_color(t: f32) -> Color {
    let wrapped = t.rem_euclid(1.0);
    let n = GEMINI_STOPS.len();
    let scaled = wrapped * n as f32;
    let idx = (scaled.floor() as usize) % n;
    let next = (idx + 1) % n;
    let frac = scaled - scaled.floor();
    let (r1, g1, b1) = GEMINI_STOPS[idx];
    let (r2, g2, b2) = GEMINI_STOPS[next];
    let lerp = |a: u8, b: u8| -> u8 { (a as f32 + (b as f32 - a as f32) * frac).round() as u8 };
    Color::Rgb(lerp(r1, r2), lerp(g1, g2), lerp(b1, b2))
}

pub fn blinking(tick: usize) -> bool {
    (tick % BLINK_PERIOD) >= BLINK_START
}

fn eye_frame(tick: usize) -> &'static [&'static str; EYE_HEIGHT] {
    if blinking(tick) {
        &EYE_BLINK[(tick % BLINK_PERIOD) - BLINK_START]
    } else {
        &EYE_LOGO
    }
}

fn eye_rows(tick: usize) -> [String; MARK_HEIGHT] {
    let matrix = eye_frame(tick);
    std::array::from_fn(|row_idx| {
        let top = matrix[row_idx * 2].as_bytes();
        let bottom = matrix[row_idx * 2 + 1].as_bytes();
        let mut s = String::with_capacity(EYE_WIDTH * 3);
        for col in 0..EYE_WIDTH {
            let t = top[col] == b'#';
            let b = bottom[col] == b'#';
            let ch = match (t, b) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            s.push(ch);
        }
        s
    })
}

fn colorize_row(text: &str, row_idx: usize, phase: f32) -> Vec<Span<'static>> {
    let chars: Vec<char> = text.chars().collect();
    let denom = chars.len().max(1) as f32;
    let row_shift = (row_idx as f32) * 0.055;
    chars
        .into_iter()
        .enumerate()
        .map(|(col, ch)| {
            if ch == ' ' {
                Span::raw(" ")
            } else {
                let col_shift = (col as f32) / (denom * 1.15);
                Span::styled(
                    ch.to_string(),
                    Style::default().fg(gemini_color(phase + row_shift + col_shift)),
                )
            }
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArtMode {
    FullWithEye,
    BigOnly,
    MidOnly,
    Compact,
}

fn pick_mode(width: usize, allow_tall: bool) -> ArtMode {
    if !allow_tall {
        return ArtMode::Compact;
    }
    if width >= FULL_WIDTH + 4 {
        ArtMode::FullWithEye
    } else if width >= BIG_WIDTH + 4 {
        ArtMode::BigOnly
    } else if width >= MID_WIDTH + 4 {
        ArtMode::MidOnly
    } else {
        ArtMode::Compact
    }
}

pub fn header_height(width: usize, allow_tall: bool) -> u16 {
    match pick_mode(width, allow_tall) {
        ArtMode::Compact => 2,
        ArtMode::FullWithEye | ArtMode::BigOnly | ArtMode::MidOnly => 10,
    }
}

/// Градиентная линия-разделитель во всю ширину в цветах Gemini.
pub fn gradient_rule(width: usize, phase: f32) -> Line<'static> {
    let w = width.max(1);
    let segments = 24usize.min(w);
    let mut spans = Vec::with_capacity(segments);
    let mut drawn = 0usize;
    for i in 0..segments {
        let edge = (w * (i + 1) + segments / 2) / segments;
        let size = edge.saturating_sub(drawn);
        if size > 0 {
            let t = phase + (i as f32) / (segments as f32);
            spans.push(Span::styled("─".repeat(size), Style::default().fg(gemini_color(t))));
            drawn = edge;
        }
    }
    Line::from(spans)
}

/// Собирает шапку без рамок: глаз + AG-UNLOCKER + подпись + градиентная линейка.
pub fn render_header(width: usize, allow_tall: bool, tick: usize, version: &str) -> Vec<Line<'static>> {
    let w = width.max(1);
    let phase = (tick as f32) * 0.018;
    let mode = pick_mode(w, allow_tall);

    if mode == ArtMode::Compact {
        let sub = format!("AG-Unlocker  —  версия {version}");
        let pad = w.saturating_sub(sub.chars().count()) / 2;
        let mut spans = vec![Span::raw(" ".repeat(pad))];
        spans.push(Span::styled(
            "AG-Unlocker",
            Style::default().fg(gemini_color(phase)).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!("  —  версия {version}"),
            Style::default().fg(STAR_MUTED),
        ));
        return vec![Line::from(spans), gradient_rule(w, phase)];
    }

    let mut lines = Vec::with_capacity(10);
    lines.push(Line::from(""));

    let eye = eye_rows(tick);
    let (block_w, word_offset, word_w) = match mode {
        ArtMode::FullWithEye => (FULL_WIDTH, EYE_WIDTH + MARK_GAP, BIG_WIDTH),
        ArtMode::BigOnly => (BIG_WIDTH, 0, BIG_WIDTH),
        ArtMode::MidOnly => (MID_WIDTH, 0, MID_WIDTH),
        ArtMode::Compact => unreachable!(),
    };
    let left_pad = w.saturating_sub(block_w) / 2;

    for row_idx in 0..MARK_HEIGHT {
        let combined = match mode {
            ArtMode::FullWithEye => format!("{}{}{}", eye[row_idx], " ".repeat(MARK_GAP), BIG[row_idx]),
            ArtMode::BigOnly => BIG[row_idx].to_string(),
            ArtMode::MidOnly => MID[row_idx].to_string(),
            ArtMode::Compact => unreachable!(),
        };
        let mut spans = vec![Span::raw(" ".repeat(left_pad))];
        spans.extend(colorize_row(&combined, row_idx, phase));
        lines.push(Line::from(spans));
    }

    // Подпись центрируется под надписью (как _place_subtitle в Hunter CLI), чтобы глаз не уводил оптический центр
    let subtitle = if w >= 64 {
        format!("Снятие клиентской блокировки Antigravity — версия {version}")
    } else {
        format!("версия {version}")
    };
    let sub_len = subtitle.chars().count();
    let word_center = left_pad + word_offset + word_w / 2;
    let sub_pad = word_center.saturating_sub(sub_len / 2);
    lines.push(Line::from(vec![
        Span::raw(" ".repeat(sub_pad)),
        Span::styled(subtitle, Style::default().fg(STAR_MUTED)),
    ]));

    lines.push(Line::from(""));
    lines.push(gradient_rule(w, phase));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ascii_art_and_eye_dimensions() {
        for row in BIG {
            assert_eq!(row.chars().count(), BIG_WIDTH);
        }
        for row in MID {
            assert_eq!(row.chars().count(), MID_WIDTH);
        }
        assert_eq!(EYE_LOGO.len(), EYE_HEIGHT);
        for row in EYE_LOGO {
            assert_eq!(row.len(), EYE_WIDTH);
        }
        for frame in EYE_BLINK {
            assert_eq!(frame.len(), EYE_HEIGHT);
            for row in frame {
                assert_eq!(row.len(), EYE_WIDTH);
            }
        }
    }

    #[test]
    fn test_blink_cycle_starts_open() {
        assert!(!blinking(0));
        assert!(!blinking(BLINK_START - 1));
        assert!(blinking(BLINK_START));
        assert!(blinking(BLINK_PERIOD - 1));
        assert!(!blinking(BLINK_PERIOD));
    }

    #[test]
    fn test_header_heights_and_render() {
        assert_eq!(header_height(128, true), 10);
        assert_eq!(header_height(100, true), 10);
        assert_eq!(header_height(78, true), 10);
        assert_eq!(header_height(50, true), 2);
        assert_eq!(header_height(128, false), 2);

        let lines = render_header(128, true, 0, "0.4.0");
        assert_eq!(lines.len(), 10);
        let compact = render_header(50, true, 0, "0.4.0");
        assert_eq!(compact.len(), 2);
    }
}
