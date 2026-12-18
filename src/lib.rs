//! cipherkit — automatic detection and multi-layer decoding of encoded strings.

pub mod codecs;
pub mod score;
pub mod search;

pub use codecs::{all_codecs, find_codec, Codec, Kind};
pub use score::{plausibility, Plausibility};
pub use search::{search, SearchOptions, SearchResult};

/// Short, single-line, printable preview of some bytes.
pub fn preview(data: &[u8], max_chars: usize) -> String {
    match std::str::from_utf8(data) {
        Ok(s) => {
            let mut out = String::new();
            for (i, c) in s.chars().enumerate() {
                if i >= max_chars {
                    out.push('…');
                    break;
                }
                match c {
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if c.is_control() => out.push('·'),
                    c => out.push(c),
                }
            }
            out
        }
        Err(_) => {
            let shown: Vec<String> = data.iter().take(16).map(|b| format!("{:02x}", b)).collect();
            let more = if data.len() > 16 { " …" } else { "" };
            format!("<{} bytes binary: {}{}>", data.len(), shown.join(" "), more)
        }
    }
}
