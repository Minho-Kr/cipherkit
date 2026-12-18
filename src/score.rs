//! Plausibility scoring: how much does a byte string look like real human text?

use std::sync::OnceLock;


const COMMON_WORDS: &[&str] = &[
    "the", "be", "to", "of", "and", "in", "that", "have", "it", "for", "not", "on", "with", "he", "as",
    "you", "do", "at", "this", "but", "his", "by", "from", "they", "we", "say", "her", "she", "or",
    "an", "will", "my", "one", "all", "would", "there", "their", "what", "so", "up", "out", "if",
    "about", "who", "get", "which", "go", "me", "when", "make", "can", "like", "time", "no", "just",
    "him", "know", "take", "people", "into", "year", "your", "good", "some", "could", "them", "see",
    "other", "than", "then", "now", "look", "only", "come", "its", "over", "think", "also", "back",
    "after", "use", "two", "how", "our", "work", "first", "well", "way", "even", "new", "want",
    "because", "any", "these", "give", "day", "most", "us", "is", "are", "was", "were", "has", "had",
    "been", "am", "hello", "hi", "world", "secret", "message", "flag", "password", "key", "test",
    "data", "text", "code", "here", "where", "why", "yes", "please", "thanks", "thank", "meet",
    "tomorrow", "today", "noon", "night", "morning", "find", "found", "hidden", "decode", "encoded",
    "quick", "brown", "fox", "jumps", "lazy", "dog", "name", "user", "admin", "help", "very", "more",
    "should", "need", "does", "did", "let", "own", "same", "tell", "every", "never", "always",
    "under", "again", "still", "between", "through", "off", "before", "great", "small", "big", "old",
];

const COMMON_BIGRAMS: &[&str] = &[
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "te", "of", "ed",
    "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le", "ve", "co",
    "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si",
    "om", "ur", "lo", "wo", "rl", "el", "ee", "ss", "ow", "ly", "ac", "il",
];

/// Small sample of ordinary English prose used to train a character-bigram model at startup.
const CORPUS: &str = "When you open the door in the morning the first thing you notice is the light. \
It comes in low and warm from the east and falls across the kitchen table where the old radio still sits. \
Most people in this town start the day the same way: they make coffee, read the news, and check the weather \
before they walk to work. The streets are quiet until about eight, and then the buses arrive and the shops \
open one after another. Children run to school with their bags bouncing behind them, and the baker on the \
corner waves to everyone who passes his window. It is not a large place, but it has a library, a small \
museum, two parks and a river that floods every few years when the snow melts in the mountains. \
Our team builds software for buildings. We measure temperature, power and air quality, and we send an \
alarm when something goes wrong. Last week the system found a broken valve on the third floor before \
anyone felt the room getting cold, so the engineers could replace it during the night. Good tools should \
explain what they are doing and why; they should be fast, honest about mistakes, and easy to learn. \
If you have a question, please write to us and we will answer as soon as we can. Thank you for reading \
this message, and remember that the meeting has moved to Thursday at noon in the large room near the \
entrance. Bring your notes, a laptop if you have one, and any ideas you would like to share with the group. \
There was a time when every letter was written by hand and carried across the country by train. People \
waited days or weeks for an answer, and they kept the letters in boxes under the bed for the rest of their \
lives. Today a message can travel around the world in less than a second, but we still feel the same \
excitement when someone we love sends us a few kind words. The secret of a good story is simple: show the \
reader something true, give them a reason to care, and then get out of the way.";

/// Breakdown of a plausibility score (all values 0.0–1.0).
#[derive(Clone, Debug, Default)]
pub struct Plausibility {
    pub total: f64,
    pub utf8: bool,
    pub printable: f64,
    pub english: f64,
    pub hangul_ratio: f64,
    pub language: f64,
    pub structured: f64,
}

fn is_hangul(c: char) -> bool {
    matches!(c as u32, 0xAC00..=0xD7A3 | 0x1100..=0x11FF | 0x3130..=0x318F)
}

/// English-likeness of ASCII-letter text, 0..1 (word hits, bigram frequency, letter density).
pub fn english_score(text: &str) -> f64 {
    let lower = text.to_ascii_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return 0.0;
    }
    let multi: Vec<&&str> = words.iter().filter(|w| w.len() > 1).collect();
    let word_frac = if multi.is_empty() {
        0.0
    } else {
        multi.iter().filter(|w| COMMON_WORDS.contains(w)).count() as f64 / multi.len() as f64
    };
    let (mut pairs, mut good) = (0usize, 0usize);
    for w in &words {
        let b = w.as_bytes();
        for p in b.windows(2) {
            pairs += 1;
            if COMMON_BIGRAMS.iter().any(|g| g.as_bytes() == p) {
                good += 1;
            }
        }
    }
    let bigram = if pairs == 0 { 0.0 } else { good as f64 / pairs as f64 };
    let bigram_norm = ((bigram - 0.08) / 0.40).clamp(0.0, 1.0);
    let model = bigram_model_score(&lower);
    let non_space = text.chars().filter(|c| !c.is_whitespace()).count().max(1);
    let letters = text.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let letter_ratio = letters as f64 / non_space as f64;
    // vowels: real words almost always have some
    let vowels = lower.chars().filter(|c| "aeiou".contains(*c)).count() as f64 / letters.max(1) as f64;
    let vowel_ok = if letters < 6 || (0.15..=0.65).contains(&vowels) { 1.0 } else { 0.5 };
    // heavy punctuation is unusual in prose
    let symbols = text.chars().filter(|c| !c.is_alphanumeric() && !c.is_whitespace()).count() as f64 / non_space as f64;
    let symbol_factor = 1.0 - ((symbols - 0.12) * 1.5).clamp(0.0, 0.6);
    (0.30 * (word_frac * 1.6).min(1.0) + 0.15 * bigram_norm + 0.40 * model + 0.15 * letter_ratio) * vowel_ok * symbol_factor
}

fn sym(c: u8) -> usize {
    if c.is_ascii_lowercase() {
        (c - b'a') as usize
    } else {
        26
    }
}

/// log2 probabilities of 27x27 character bigrams (a-z + "space"), trained on `CORPUS`.
fn bigram_table() -> &'static Vec<f64> {
    static TABLE: OnceLock<Vec<f64>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut counts = vec![1.0f64; 27 * 27]; // add-one smoothing
        let text = CORPUS.to_ascii_lowercase();
        let syms: Vec<usize> = text.bytes().map(sym).collect();
        for w in syms.windows(2) {
            if !(w[0] == 26 && w[1] == 26) {
                counts[w[0] * 27 + w[1]] += 1.0;
            }
        }
        for row in 0..27 {
            let total: f64 = counts[row * 27..row * 27 + 27].iter().sum();
            for col in 0..27 {
                counts[row * 27 + col] = (counts[row * 27 + col] / total).log2();
            }
        }
        counts
    })
}

/// How well lowercase ASCII text fits the English character-bigram model (0..1).
pub fn bigram_model_score(lower: &str) -> f64 {
    let table = bigram_table();
    let mut syms: Vec<usize> = vec![26];
    for b in lower.bytes() {
        let s = sym(b);
        if !(s == 26 && syms.last() == Some(&26)) {
            syms.push(s);
        }
    }
    if syms.last() != Some(&26) {
        syms.push(26);
    }
    if syms.len() < 3 {
        return 0.0;
    }
    let avg: f64 = syms.windows(2).map(|w| table[w[0] * 27 + w[1]]).sum::<f64>() / (syms.len() - 1) as f64;
    // English prose averages about -3.5..-3.8 bits per bigram under this model; shifted or random letters -4.3..-5.5
    ((avg + 4.7) / 1.1).clamp(0.0, 1.0)
}

/// At least two well-formed `<tag>` / `</tag>` markers (HTML/XML fragments).
fn looks_like_markup(text: &str) -> bool {
    let b = text.as_bytes();
    let mut tags = 0;
    for (i, &c) in b.iter().enumerate() {
        if c != b'<' {
            continue;
        }
        let mut j = i + 1;
        if b.get(j) == Some(&b'/') {
            j += 1;
        }
        let start = j;
        while j < b.len() && b[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if j > start && b[start].is_ascii_alphabetic() && matches!(b.get(j), Some(b'>') | Some(b' ') | Some(b'/')) {
            tags += 1;
        }
    }
    tags >= 2 && text.contains('>')
}

/// Score how plausible it is that `data` is the final, human-readable plaintext.
pub fn plausibility(data: &[u8]) -> Plausibility {
    let text = match std::str::from_utf8(data) {
        Ok(t) => t,
        Err(_) => {
            let printable = data.iter().filter(|b| (32..127).contains(*b) || b"\n\r\t".contains(b)).count() as f64
                / data.len().max(1) as f64;
            return Plausibility { total: 0.05 * printable, printable, ..Default::default() };
        }
    };
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return Plausibility { utf8: true, ..Default::default() };
    }
    let printable = chars
        .iter()
        .filter(|&&c| !(c.is_control() && !"\n\r\t".contains(c)) && c != '\u{FFFD}')
        .count() as f64
        / chars.len() as f64;

    let hangul = chars.iter().filter(|&&c| is_hangul(c)).count();
    let ascii_letters = chars.iter().filter(|c| c.is_ascii_alphabetic()).count();
    let other_letters = chars.iter().filter(|&&c| c.is_alphabetic() && !c.is_ascii() && !is_hangul(c)).count();
    let all_letters = hangul + ascii_letters + other_letters;
    let english = english_score(text);
    let hangul_ratio = if all_letters == 0 { 0.0 } else { hangul as f64 / all_letters as f64 };

    let language = if all_letters == 0 {
        0.1
    } else {
        // weighted blend: Hangul syllables are strong evidence, ASCII is weighted by how English it reads
        (hangul as f64 * 0.95 + ascii_letters as f64 * english + other_letters as f64 * 0.55) / all_letters as f64
    };

    let trimmed = text.trim();
    let structured = if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
    {
        0.9
    } else if looks_like_markup(trimmed) {
        0.7
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        0.75
    } else {
        0.0
    };

    let short = (0.4 + 0.15 * chars.len() as f64).min(1.0);
    let total = printable * printable * language.max(structured) * short;
    Plausibility { total, utf8: true, printable, english, hangul_ratio, language, structured }
}
