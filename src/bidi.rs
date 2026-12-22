//! Bidi-aware text layout for Persian (RTL) text in egui 0.37.
//!
//! epaint 0.37 has no Unicode bidi algorithm: it guesses a single direction per font run and
//! concatenates the font runs of a section left-to-right. A mixed line such as
//! `متصل از طریق تور · SOCKS 127.0.0.1:19071` therefore either reverses the Latin token (when
//! shaped as one RTL run) or keeps the Persian words in left-to-right order (when the section is
//! split across the Latin and Persian font faces).
//!
//! This module reorders the text itself before handing it to epaint. A line is decomposed into
//! units:
//!   * LTR runs (Latin/number tokens, including internal spaces and punctuation) stay whole;
//!   * RTL runs are split into single Persian words (so each word resolves to one font face and is
//!     shaped right-to-left as one run) plus standalone neutral atoms;
//!   * neutral text between runs of different directions stays a standalone unit.
//!
//! For right-to-left lines the unit order is reversed, and the atoms of every RTL unit are
//! reversed as well, giving the visual left-to-right order expected by epaint. Each emitted
//! section is either one LTR run or one Persian word, so neither can be split in a way that
//! breaks the word/token order.

use eframe::egui;
use egui::text::{ByteIndex, LayoutJob, LayoutSection, TextFormat};
use egui::{Align, Color32, FontId};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    Rtl,
    Ltr,
}

/// Numeric characters: shaped left-to-right and grouped with LTR tokens, but weak for paragraph
/// direction (a line starting with a digit followed by Persian text is still an RTL line).
fn is_digit(c: char) -> bool {
    matches!(c, '0'..='9' | '\u{0660}'..='\u{0669}' | '\u{06F0}'..='\u{06F9}')
}

/// Strong directional class of a character; `None` for neutral characters (spaces, punctuation,
/// symbols) which are kept as their own atoms inside RTL runs. Digits return `Some(Dir::Ltr)`;
/// use [`is_rtl_line`] (which ignores digits) for paragraph direction.
pub fn char_dir(c: char) -> Option<Dir> {
    match c {
        // Arabic-Indic and Extended Arabic-Indic digits read left-to-right like ASCII digits.
        '\u{0660}'..='\u{0669}' | '\u{06F0}'..='\u{06F9}' => Some(Dir::Ltr),
        // Hebrew, Arabic (includes Arabic punctuation), Syriac, Thaana, NKo, Samaritan, Arabic
        // Extended-A, presentation forms, ZWNJ, RLM.
        '\u{0590}'..='\u{05FF}'
        | '\u{0600}'..='\u{06FF}'
        | '\u{0700}'..='\u{074F}'
        | '\u{0750}'..='\u{077F}'
        | '\u{0780}'..='\u{07BF}'
        | '\u{08A0}'..='\u{08FF}'
        | '\u{FB1D}'..='\u{FDFF}'
        | '\u{FE70}'..='\u{FEFF}'
        | '\u{200C}'
        | '\u{200F}' => Some(Dir::Rtl),
        '0'..='9' | 'A'..='Z' | 'a'..='z' => Some(Dir::Ltr),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub text: String,
    pub rtl: bool,
}

/// Arabic-Indic digits (U+0660-0669, U+06F0-06F9) are shaped left-to-right but belong to the
/// Arabic script, so epaint would guess RTL for a section that mixes them with Latin letters
/// (e.g. `۶. UDP → REJECT` came out as `TCEJER → PDU .۶`). They are emitted as standalone
/// sections and never merged into a Latin phrase.
fn is_arabic_digit(c: char) -> bool {
    matches!(c, '\u{0660}'..='\u{0669}' | '\u{06F0}'..='\u{06F9}')
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Strong(Dir, String),
    ArabicDigit(String),
    Neutral(String),
}

/// Splits a line into strong-direction tokens and neutral gaps in logical order.
fn pieces(line: &str) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    for c in line.chars() {
        if is_arabic_digit(c) {
            match out.last_mut() {
                Some(Piece::ArabicDigit(s)) => s.push(c),
                _ => out.push(Piece::ArabicDigit(c.to_string())),
            }
            continue;
        }
        match char_dir(c) {
            Some(dir) => match out.last_mut() {
                Some(Piece::Strong(cur, s)) if *cur == dir => s.push(c),
                _ => out.push(Piece::Strong(dir, c.to_string())),
            },
            None => match out.last_mut() {
                Some(Piece::Neutral(s)) => s.push(c),
                _ => out.push(Piece::Neutral(c.to_string())),
            },
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Unit {
    /// Left-to-right phrase, kept whole (including internal spaces/punctuation).
    Ltr(String),
    /// Arabic-Indic number, emitted as its own left-to-right section.
    ArabicDigit(String),
    /// Right-to-left run as atoms (Persian words and the neutrals between them), logical order.
    Rtl(Vec<String>),
    /// Neutral text at a boundary between runs (or at the start/end of the line).
    Neutral(String),
}

fn units(line: &str) -> Vec<Unit> {
    let pcs = pieces(line);
    let mut out = Vec::new();
    let mut i = 0;
    while i < pcs.len() {
        match &pcs[i] {
            Piece::Strong(Dir::Ltr, s) => {
                let mut text = s.clone();
                while i + 2 < pcs.len()
                    && matches!(pcs[i + 1], Piece::Neutral(_))
                    && matches!(pcs[i + 2], Piece::Strong(Dir::Ltr, _))
                {
                    if let Piece::Neutral(n) = &pcs[i + 1] {
                        text.push_str(n);
                    }
                    if let Piece::Strong(_, next) = &pcs[i + 2] {
                        text.push_str(next);
                    }
                    i += 2;
                }
                out.push(Unit::Ltr(text));
            }
            Piece::Strong(Dir::Rtl, s) => {
                let mut atoms = vec![s.clone()];
                while i + 2 < pcs.len()
                    && matches!(pcs[i + 1], Piece::Neutral(_))
                    && matches!(pcs[i + 2], Piece::Strong(Dir::Rtl, _))
                {
                    if let Piece::Neutral(n) = &pcs[i + 1] {
                        atoms.push(n.clone());
                    }
                    if let Piece::Strong(_, next) = &pcs[i + 2] {
                        atoms.push(next.clone());
                    }
                    i += 2;
                }
                out.push(Unit::Rtl(atoms));
            }
            Piece::ArabicDigit(s) => out.push(Unit::ArabicDigit(s.clone())),
            Piece::Neutral(n) => out.push(Unit::Neutral(n.clone())),
        }
        i += 1;
    }
    out
}

/// True when the line's first strong (non-digit) character is right-to-left.
pub fn is_rtl_line(line: &str) -> bool {
    line.chars()
        .filter(|c| !is_digit(*c))
        .find_map(char_dir)
        == Some(Dir::Rtl)
}

/// Mirrors a bracket character for right-to-left rendering (`Bidi_Mirrored` characters).
fn mirror_char(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        '«' => '»',
        '»' => '«',
        '‹' => '›',
        '›' => '‹',
        _ => c,
    }
}

/// Neutral text inside a right-to-left context: the run is reversed and brackets are mirrored.
/// Symmetric separators (` · `, ` / `, ` → `) are unchanged, while ` (` becomes `) `.
fn rtl_neutral(text: &str) -> String {
    text.chars().rev().map(mirror_char).collect()
}

/// Directional sections in visual (left-to-right) order, ready to be appended to a `LayoutJob`.
/// Every RTL section is a single Persian word or a neutral atom, so epaint cannot split it across
/// font faces and reorder its parts.
pub fn visual_runs(line: &str) -> Vec<Run> {
    let rtl_line = is_rtl_line(line);
    let mut units = units(line);
    if rtl_line {
        units.reverse();
    }
    let mut out = Vec::new();
    for unit in units {
        match unit {
            Unit::Ltr(text) | Unit::ArabicDigit(text) => out.push(Run { text, rtl: false }),
            Unit::Neutral(text) => {
                let text = if rtl_line { rtl_neutral(&text) } else { text };
                out.push(Run { text, rtl: false });
            }
            Unit::Rtl(atoms) => {
                for atom in atoms.into_iter().rev() {
                    if atom.chars().any(|c| char_dir(c) == Some(Dir::Rtl)) {
                        out.push(Run { text: atom, rtl: true });
                    } else {
                        out.push(Run {
                            text: rtl_neutral(&atom),
                            rtl: false,
                        });
                    }
                }
            }
        }
    }
    // Drop empty sections (never expected, but keeps `LayoutJob` clean).
    out.retain(|r| !r.text.is_empty());
    out
}

/// Builds a `LayoutJob` for `text` whose sections are the visual-order directional runs (see
/// [`visual_runs`]). Line breaks (`\n`) are preserved.
pub fn layout_job(
    text: &str,
    font_id: FontId,
    color: Color32,
    wrap_width: f32,
    halign: Align,
    max_rows: usize,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.halign = halign;
    job.wrap.max_width = wrap_width;
    job.wrap.max_rows = max_rows.max(1);
    // Multi-row paragraphs may break inside a long unbreakable token (URLs, host:port,
    // Windows paths): epaint only breaks words at spaces otherwise, so one long Latin
    // token would push the whole row past the box.
    job.wrap.break_anywhere = max_rows > 1;
    let format = TextFormat {
        font_id,
        color,
        ..Default::default()
    };
    // Push sections directly instead of using `LayoutJob::append`: `append` merges consecutive
    // sections that share the same `TextFormat` into one, which would undo the split and shape
    // the whole line as a single (possibly reversed) run again.
    let mut push = |job: &mut LayoutJob, text: &str| {
        let start = ByteIndex(job.text.len());
        job.text.push_str(text);
        let end = ByteIndex(job.text.len());
        job.sections.push(LayoutSection {
            leading_space: 0.0,
            byte_range: start..end,
            format: format.clone(),
        });
    };
    let mut first_line = true;
    for line in text.split('\n') {
        if !first_line {
            push(&mut job, "\n");
        }
        first_line = false;
        for run in visual_runs(line) {
            push(&mut job, &run.text);
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(runs: &[Run]) -> Vec<&str> {
        runs.iter().map(|r| r.text.as_str()).collect()
    }

    #[test]
    fn long_paragraph_wraps_at_the_given_width() {
        let ctx = egui::Context::default();
        // Fonts exist only inside a frame.
        let _ = ctx.run_ui(Default::default(), |ctx| {
            let text = "این یک پاراگراف طولانی فارسی است که باید در عرض مشخصی شکسته شود و چند خط تولید کند تا جدول درست کار کند";
            let job = layout_job(
                text,
                FontId::proportional(11.0),
                egui::Color32::WHITE,
                160.0,
                Align::Center,
                6,
            );
            let galley = ctx.fonts_mut(|fonts| fonts.layout_job(job));
            assert!(
                galley.rows.len() > 1,
                "paragraph did not wrap: {} rows",
                galley.rows.len()
            );
            for row in &galley.rows {
                assert!(
                    row.visuals.mesh_bounds.size().x <= 170.0,
                    "row too wide: {}",
                    row.visuals.mesh_bounds.size().x
                );
            }
        });
    }

    #[test]
    fn home_tab_paragraph_wraps_at_the_given_width() {
        let ctx = egui::Context::default();
        let _ = ctx.run_ui(Default::default(), |ctx| {
            let text = "هر فرمتی که فروشنده داده را وارد کنید: host:port، host:port:user:pass یا URL کامل (socks5:// یا http://). با «زنجیره از Tor» اتصال به پروکسی از داخل تور انجام می‌شود (اول تور وصل، بعد خروجی نهایی Residential IP).";
            let job = layout_job(
                text,
                FontId::proportional(11.0),
                egui::Color32::WHITE,
                316.0,
                Align::Center,
                5,
            );
            let galley = ctx.fonts_mut(|fonts| fonts.layout_job(job));
            for row in &galley.rows {
                assert!(
                    row.visuals.mesh_bounds.size().x <= 326.0,
                    "row too wide: {} ({:?})",
                    row.visuals.mesh_bounds.size().x,
                    row.text()
                );
                assert!(
                    row.visuals.mesh_bounds.min.x >= -1.0,
                    "row starts left of the box: {} ({:?})",
                    row.visuals.mesh_bounds.min.x,
                    row.text()
                );
            }
        });
    }

    #[test]
    fn pure_lines_are_single_runs() {
        assert_eq!(texts(&visual_runs("Tor Disconnected")), ["Tor Disconnected"]);
        assert!(!visual_runs("Tor Disconnected")[0].rtl);
    }

    #[test]
    fn pure_persian_reverses_word_order_but_keeps_words_whole() {
        let runs = visual_runs("تور قطع است");
        assert_eq!(texts(&runs), ["است", " ", "قطع", " ", "تور"]);
        assert!(runs[0].rtl && runs[2].rtl && runs[4].rtl);
        assert!(!runs[1].rtl && !runs[3].rtl);
    }

    #[test]
    fn rtl_line_emits_ltr_token_intact_in_visual_order() {
        let runs = visual_runs("متصل از طریق تور · SOCKS 127.0.0.1:19071");
        assert_eq!(
            texts(&runs),
            [
                "SOCKS 127.0.0.1:19071",
                " · ",
                "تور",
                " ",
                "طریق",
                " ",
                "از",
                " ",
                "متصل"
            ]
        );
        assert!(!runs[0].rtl && !runs[1].rtl);
        assert!(runs[2].rtl);
    }

    #[test]
    fn multiple_latin_tokens_in_persian_line() {
        let runs = visual_runs("تونل روشن · TUN میهومو · خروجی تور");
        assert_eq!(
            texts(&runs),
            [
                "تور",
                " ",
                "خروجی",
                " · ",
                "میهومو",
                " ",
                "TUN",
                " · ",
                "روشن",
                " ",
                "تونل"
            ]
        );
        assert!(!runs[6].rtl);
        assert!(runs[0].rtl && runs[4].rtl && runs[10].rtl);
    }

    #[test]
    fn ltr_line_keeps_logical_order_and_reverses_embedded_persian_words() {
        let runs = visual_runs("Tunnel is ON · خروجی تور Tor");
        assert_eq!(
            texts(&runs),
            [
                "Tunnel is ON",
                " · ",
                "تور",
                " ",
                "خروجی",
                " ",
                "Tor"
            ]
        );
        assert!(!runs[0].rtl);
        assert!(runs[2].rtl && runs[4].rtl);
    }

    #[test]
    fn persian_numbered_list_line_stays_rtl() {
        let runs = visual_runs("۱. دامنه‌های مسدود → REJECT");
        assert_eq!(
            texts(&runs),
            ["REJECT", " → ", "مسدود", " ", "دامنه‌های", " .", "۱"]
        );
        assert!(!runs[0].rtl);
        assert!(runs[2].rtl && runs[4].rtl);
    }

    #[test]
    fn rtl_parentheses_are_reversed_and_mirrored() {
        // "تونل (خروجی)" must look like "(خروجی) تونل" left-to-right.
        let runs = visual_runs("تونل (خروجی)");
        assert_eq!(texts(&runs), ["(", "خروجی", ") ", "تونل"]);
        let joined: String = runs.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(joined, "(خروجی) تونل");
    }

    #[test]
    fn arabic_digit_does_not_merge_with_latin_phrase() {
        let runs = visual_runs("۶. UDP → REJECT (حالت تور تنها)");
        assert_eq!(
            texts(&runs),
            [
                "۶",
                ". ",
                "UDP → REJECT",
                " (",
                "تنها",
                " ",
                "تور",
                " ",
                "حالت",
                ")"
            ]
        );
        assert!(!runs[0].rtl && !runs[2].rtl);
        assert!(runs[4].rtl && runs[6].rtl && runs[8].rtl);
    }

    #[test]
    fn layout_job_keeps_one_section_per_visual_run() {
        let sample = "۱. دامنه‌های مسدود → REJECT";
        let job = layout_job(
            sample,
            FontId::proportional(12.0),
            Color32::WHITE,
            f32::INFINITY,
            Align::LEFT,
            usize::MAX,
        );
        let runs = visual_runs(sample);
        assert_eq!(job.sections.len(), runs.len());
        assert!(job.sections.len() > 1, "sections must not be merged");
    }

    #[test]
    fn ltr_tokens_with_punctuation_stay_together() {
        let runs = visual_runs("خروجی WFP: 2 filters");
        assert_eq!(
            texts(&runs),
            ["WFP: 2 filters", " ", "خروجی"]
        );
        assert!(!runs[0].rtl);
        assert!(runs[2].rtl);
    }
}
