//! Every encoder/decoder cipherkit knows. All implemented from scratch.

/// How a codec behaves during automatic search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Strict format with its own alphabet (base64, hex, ...). Rejects input that doesn't fit.
    Encoding,
    /// Letter/character substitution that applies to almost any text (ROT13, Caesar, reverse, ...).
    Transform,
    /// Produces a final, human-readable view and is never decoded further (JWT).
    Terminal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Base64,
    Base64Url,
    Base32,
    Base58,
    Hex,
    Url,
    Html,
    QuotedPrintable,
    Binary,
    Octal,
    Decimal,
    Morse,
    Rot13,
    Rot47,
    Caesar(u8),
    Atbash,
    Reverse,
    Jwt,
}

#[derive(Clone, Debug)]
pub struct Codec {
    pub name: String,
    pub kind: Kind,
    op: Op,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn mk(name: &str, kind: Kind, op: Op) -> Codec {
    Codec { name: name.to_string(), kind, op }
}

/// All codecs in search order (strict encodings first, then transforms).
pub fn all_codecs() -> Vec<Codec> {
    use Kind::*;
    let mut v = vec![
        mk("jwt", Terminal, Op::Jwt),
        mk("base64", Encoding, Op::Base64),
        mk("base64url", Encoding, Op::Base64Url),
        mk("base32", Encoding, Op::Base32),
        mk("base58", Encoding, Op::Base58),
        mk("hex", Encoding, Op::Hex),
        mk("url", Encoding, Op::Url),
        mk("html", Encoding, Op::Html),
        mk("quoted-printable", Encoding, Op::QuotedPrintable),
        mk("binary", Encoding, Op::Binary),
        mk("octal", Encoding, Op::Octal),
        mk("decimal", Encoding, Op::Decimal),
        mk("morse", Encoding, Op::Morse),
        mk("rot13", Transform, Op::Rot13),
        mk("rot47", Transform, Op::Rot47),
        mk("atbash", Transform, Op::Atbash),
        mk("reverse", Transform, Op::Reverse),
    ];
    for n in 1..26u8 {
        if n != 13 {
            v.push(mk(&format!("caesar-{}", n), Transform, Op::Caesar(n)));
        }
    }
    v
}

/// Look a codec up by name or common alias (`b64`, `caesar3`, `qp`, `rot-13`, ...).
pub fn find_codec(name: &str) -> Option<Codec> {
    let n = name.trim().to_ascii_lowercase().replace('_', "-");
    let canon = match n.as_str() {
        "b64" | "base-64" => "base64".to_string(),
        "b64url" | "base64-url" | "base64url" => "base64url".to_string(),
        "b32" => "base32".to_string(),
        "b58" => "base58".to_string(),
        "hexadecimal" | "base16" => "hex".to_string(),
        "urlencode" | "percent" | "url-encoding" => "url".to_string(),
        "html-entities" | "entities" => "html".to_string(),
        "qp" | "quotedprintable" => "quoted-printable".to_string(),
        "bin" => "binary".to_string(),
        "oct" => "octal".to_string(),
        "dec" | "bytes" => "decimal".to_string(),
        "rot-13" | "caesar-13" | "caesar13" => "rot13".to_string(),
        "rot-47" => "rot47".to_string(),
        "rev" | "reversed" => "reverse".to_string(),
        other => {
            if let Some(num) = other.strip_prefix("caesar").map(|s| s.trim_start_matches('-')) {
                match num.parse::<u8>() {
                    Ok(k) if (1..26).contains(&k) && k != 13 => format!("caesar-{}", k),
                    _ => other.to_string(),
                }
            } else {
                other.to_string()
            }
        }
    };
    all_codecs().into_iter().find(|c| c.name == canon)
}

impl Codec {
    /// Human explanation of what makes input look like this format.
    pub fn describe(&self) -> &'static str {
        match self.op {
            Op::Base64 => "only A-Z a-z 0-9 + / characters with valid '=' padding and zero tail bits",
            Op::Base64Url => "only A-Z a-z 0-9 - _ characters (URL-safe base64) with zero tail bits",
            Op::Base32 => "only A-Z 2-7 characters with a valid base32 length and padding",
            Op::Base58 => "only the Bitcoin base58 alphabet (no 0 O I l)",
            Op::Hex => "only hex digits (optionally spaced / 0x / \\x / ':' separated), even length",
            Op::Url => "contains %XX percent escapes",
            Op::Html => "contains HTML entities like &amp; or &#65;",
            Op::QuotedPrintable => "contains =XX quoted-printable escapes or soft line breaks",
            Op::Binary => "only 0/1 digits forming whole bytes",
            Op::Octal => "a list of octal numbers 0-377",
            Op::Decimal => "a list of decimal numbers 0-255",
            Op::Morse => "only dots, dashes, spaces and slashes forming valid Morse letters",
            Op::Rot13 => "ROT13 letter rotation; kept because the chain through it scores best",
            Op::Rot47 => "ROT47 printable-ASCII rotation; kept because the chain through it scores best",
            Op::Caesar(_) => "Caesar alphabet shift; kept because the chain through it scores best",
            Op::Atbash => "Atbash mirrored alphabet (a<->z); kept because the chain through it scores best",
            Op::Reverse => "reversed text; kept because the chain through it scores best",
            Op::Jwt => "three dot-separated base64url parts whose header is JSON with \"alg\"",
        }
    }

    /// Decode `input`. Returns `None` when the input does not fit this format.
    pub fn decode(&self, input: &[u8]) -> Option<Vec<u8>> {
        let out = match self.op {
            Op::Base64 => b64_decode(input, B64),
            Op::Base64Url => b64_decode(input, B64URL),
            Op::Base32 => b32_decode(input),
            Op::Base58 => b58_decode(trim(input)),
            Op::Hex => hex_decode(input),
            Op::Url => url_decode(input),
            Op::Html => html_decode(input),
            Op::QuotedPrintable => qp_decode(input),
            Op::Binary => binary_decode(input),
            Op::Octal => number_list_decode(input, 8),
            Op::Decimal => number_list_decode(input, 10),
            Op::Morse => morse_decode(input),
            Op::Rot13 => Some(caesar(input, 13)),
            Op::Rot47 => Some(rot47(input)),
            Op::Caesar(n) => Some(caesar(input, 26 - n)),
            Op::Atbash => Some(atbash(input)),
            Op::Reverse => reverse(input),
            Op::Jwt => jwt_view(input),
        }?;
        if out.is_empty() || out == input {
            return None;
        }
        Some(out)
    }

    /// Encode `input` (the inverse of `decode`).
    pub fn encode(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        Ok(match self.op {
            Op::Base64 => b64_encode(input, B64, true),
            Op::Base64Url => b64_encode(input, B64URL, false),
            Op::Base32 => b32_encode(input),
            Op::Base58 => b58_encode(input),
            Op::Hex => input.iter().flat_map(|b| format!("{:02x}", b).into_bytes()).collect(),
            Op::Url => url_encode(input),
            Op::Html => html_encode(input)?,
            Op::QuotedPrintable => qp_encode(input),
            Op::Binary => join_bytes(input, |b| format!("{:08b}", b)),
            Op::Octal => join_bytes(input, |b| format!("{:03o}", b)),
            Op::Decimal => join_bytes(input, |b| b.to_string()),
            Op::Morse => morse_encode(input)?,
            Op::Rot13 => caesar(input, 13),
            Op::Rot47 => rot47(input),
            Op::Caesar(n) => caesar(input, n),
            Op::Atbash => atbash(input),
            Op::Reverse => reverse(input).ok_or("reverse needs UTF-8 text")?,
            Op::Jwt => return Err("jwt is decode-only (cipherkit never signs or verifies tokens)".into()),
        })
    }
}

fn trim(input: &[u8]) -> &[u8] {
    let s = input.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(input.len());
    let e = input.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(s, |p| p + 1);
    &input[s..e]
}

fn join_bytes(input: &[u8], f: impl Fn(u8) -> String) -> Vec<u8> {
    input.iter().map(|&b| f(b)).collect::<Vec<_>>().join(" ").into_bytes()
}

// ---------- radix encodings ----------

fn bits_decode(body: &[u8], alpha: &[u8], width: u32) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() * width as usize / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in body {
        let v = alpha.iter().position(|&a| a == c)? as u32;
        buf = (buf << width) | v;
        bits += width;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    // canonical encodings leave the unused tail bits at zero
    if buf != 0 {
        return None;
    }
    Some(out)
}

fn strip_padding(input: &[u8], block: usize, max_pad: usize) -> Option<Vec<u8>> {
    let s: Vec<u8> = input.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    let body_len = s.iter().rposition(|&c| c != b'=').map_or(0, |p| p + 1);
    let pad = s.len() - body_len;
    if pad > max_pad || (pad > 0 && !s.len().is_multiple_of(block)) {
        return None;
    }
    Some(s[..body_len].to_vec())
}

fn b64_decode(input: &[u8], alpha: &[u8; 64]) -> Option<Vec<u8>> {
    let body = strip_padding(input, 4, 2)?;
    if body.len() < 2 || body.len() % 4 == 1 {
        return None;
    }
    bits_decode(&body, alpha, 6)
}

fn b64_encode(data: &[u8], alpha: &[u8; 64], pad: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(alpha[((n >> (18 - 6 * i)) & 63) as usize]);
            } else if pad {
                out.push(b'=');
            }
        }
    }
    out
}

fn b32_decode(input: &[u8]) -> Option<Vec<u8>> {
    let body = strip_padding(input, 8, 6)?;
    if body.len() < 2 || ![0, 2, 4, 5, 7].contains(&(body.len() % 8)) {
        return None;
    }
    let upper: Vec<u8> = body.iter().map(|c| c.to_ascii_uppercase()).collect();
    bits_decode(&upper, B32, 5)
}

fn b32_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize]);
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize]);
    }
    while out.len() % 8 != 0 {
        out.push(b'=');
    }
    out
}

fn b58_decode(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() < 2 || s.len() > 4096 {
        return None;
    }
    let zeros = s.iter().take_while(|&&c| c == b'1').count();
    let mut num: Vec<u8> = Vec::new(); // big-endian base-256
    for &c in s {
        let mut carry = B58.iter().position(|&a| a == c)? as u32;
        for byte in num.iter_mut().rev() {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            num.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(num);
    Some(out)
}

fn b58_encode(data: &[u8]) -> Vec<u8> {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new(); // little-endian base-58
    for &b in data {
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = vec![b'1'; zeros];
    out.extend(digits.iter().rev().map(|&d| B58[d as usize]));
    out
}

fn hex_val(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn hex_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut digits = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        let next = input.get(i + 1).copied();
        if (c == b'0' || c == b'\\') && matches!(next, Some(b'x') | Some(b'X')) {
            i += 2;
            continue;
        }
        if c.is_ascii_whitespace() || c == b':' || c == b',' {
            i += 1;
            continue;
        }
        digits.push(hex_val(c)?);
        i += 1;
    }
    if digits.len() < 2 || digits.len() % 2 != 0 {
        return None;
    }
    Some(digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

// ---------- web encodings ----------

fn url_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut escapes = 0;
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'%' => {
                let h = hex_val(*input.get(i + 1)?)?;
                let l = hex_val(*input.get(i + 2)?)?;
                out.push((h << 4) | l);
                escapes += 1;
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    (escapes > 0).then_some(out)
}

fn url_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in input {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b);
        } else {
            out.extend(format!("%{:02X}", b).into_bytes());
        }
    }
    out
}

const ENTITIES: &[(&str, char)] = &[
    ("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("nbsp", '\u{a0}'),
    ("copy", '©'), ("reg", '®'), ("trade", '™'), ("hellip", '…'), ("mdash", '—'), ("ndash", '–'),
    ("lsquo", '‘'), ("rsquo", '’'), ("ldquo", '“'), ("rdquo", '”'), ("euro", '€'), ("pound", '£'),
    ("yen", '¥'), ("cent", '¢'), ("deg", '°'), ("times", '×'), ("divide", '÷'), ("middot", '·'),
    ("laquo", '«'), ("raquo", '»'), ("sect", '§'), ("para", '¶'), ("plusmn", '±'), ("bull", '•'),
];

fn html_decode(input: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(input).ok()?;
    let mut out = String::with_capacity(s.len());
    let mut replaced = 0;
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos..];
        let semi = rest[1..].find(';').filter(|&p| p <= 10);
        let decoded = semi.and_then(|p| {
            let ent = &rest[1..=p];
            let ch = if let Some(num) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                u32::from_str_radix(num, 16).ok().and_then(char::from_u32)
            } else if let Some(num) = ent.strip_prefix('#') {
                num.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                ENTITIES.iter().find(|(n, _)| *n == ent).map(|(_, c)| *c)
            };
            ch.map(|c| (c, p + 2))
        });
        match decoded {
            Some((c, len)) => {
                out.push(c);
                replaced += 1;
                rest = &rest[len..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    (replaced > 0).then(|| out.into_bytes())
}

fn html_encode(input: &[u8]) -> Result<Vec<u8>, String> {
    let s = std::str::from_utf8(input).map_err(|_| "html encoding needs UTF-8 text")?;
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_ascii() => out.push(c),
            c => out.push_str(&format!("&#{};", c as u32)),
        }
    }
    Ok(out.into_bytes())
}

fn qp_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut escapes = 0;
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'=' {
            match (input.get(i + 1).copied(), input.get(i + 2).copied()) {
                (Some(b'\r'), Some(b'\n')) => i += 3,
                (Some(b'\n'), _) => i += 2,
                (Some(h), Some(l)) => {
                    out.push((hex_val(h)? << 4) | hex_val(l)?);
                    i += 3;
                }
                _ => return None,
            }
            escapes += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (escapes > 0).then_some(out)
}

fn qp_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut line = 0;
    for (i, &b) in input.iter().enumerate() {
        let trailing_space = b == b' ' && matches!(input.get(i + 1), None | Some(b'\n'));
        let piece: Vec<u8> = if b == b'\n' {
            line = 0;
            out.push(b'\n');
            continue;
        } else if (33..=126).contains(&b) && b != b'=' || (b == b' ' && !trailing_space) {
            vec![b]
        } else {
            format!("={:02X}", b).into_bytes()
        };
        if line + piece.len() > 75 {
            out.extend_from_slice(b"=\n");
            line = 0;
        }
        line += piece.len();
        out.extend(piece);
    }
    out
}

// ---------- number lists ----------

fn binary_decode(input: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(input).ok()?;
    let tokens: Vec<&str> = s.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() || !tokens.iter().all(|t| t.bytes().all(|b| b == b'0' || b == b'1')) {
        return None;
    }
    let groups: Vec<String> = if tokens.len() > 1 && tokens.iter().all(|t| t.len() <= 8) {
        tokens.iter().map(|t| t.to_string()).collect()
    } else {
        let joined: String = tokens.concat();
        if !joined.len().is_multiple_of(8) {
            return None;
        }
        joined.as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
    };
    if groups.is_empty() {
        return None;
    }
    groups.iter().map(|g| u8::from_str_radix(g, 2).ok()).collect()
}

fn number_list_decode(input: &[u8], radix: u32) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(input).ok()?;
    let tokens: Vec<&str> = s
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '\\')
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() < 2 {
        return None;
    }
    tokens
        .iter()
        .map(|t| {
            let t = if radix == 8 { t.trim_start_matches("0o") } else { t };
            if t.is_empty() || t.len() > 3 || !t.chars().all(|c| c.is_digit(radix)) {
                return None;
            }
            u32::from_str_radix(t, radix).ok().filter(|&v| v <= 255).map(|v| v as u8)
        })
        .collect()
}

// ---------- Morse ----------

const MORSE: &[(char, &str)] = &[
    ('A', ".-"), ('B', "-..."), ('C', "-.-."), ('D', "-.."), ('E', "."), ('F', "..-."), ('G', "--."),
    ('H', "...."), ('I', ".."), ('J', ".---"), ('K', "-.-"), ('L', ".-.."), ('M', "--"), ('N', "-."),
    ('O', "---"), ('P', ".--."), ('Q', "--.-"), ('R', ".-."), ('S', "..."), ('T', "-"), ('U', "..-"),
    ('V', "...-"), ('W', ".--"), ('X', "-..-"), ('Y', "-.--"), ('Z', "--.."), ('0', "-----"),
    ('1', ".----"), ('2', "..---"), ('3', "...--"), ('4', "....-"), ('5', "....."), ('6', "-...."),
    ('7', "--..."), ('8', "---.."), ('9', "----."), ('.', ".-.-.-"), (',', "--..--"), ('?', "..--.."),
    ('\'', ".----."), ('!', "-.-.--"), ('/', "-..-."), ('(', "-.--."), (')', "-.--.-"), ('&', ".-..."),
    (':', "---..."), (';', "-.-.-."), ('=', "-...-"), ('+', ".-.-."), ('-', "-....-"), ('_', "..--.-"),
    ('"', ".-..-."), ('$', "...-..-"), ('@', ".--.-."),
];

fn morse_decode(input: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(input).ok()?.trim();
    if !s.chars().all(|c| matches!(c, '.' | '-' | '_' | '/' | '|') || c.is_whitespace())
        || !s.contains(['.', '-'])
    {
        return None;
    }
    let s = s.replace('_', "-").replace('|', "/");
    let words: Vec<String> = if s.contains('/') {
        s.split('/').map(|w| w.to_string()).collect()
    } else {
        s.split("  ").map(|w| w.to_string()).collect()
    };
    let mut out = Vec::new();
    for w in words.iter().filter(|w| !w.trim().is_empty()) {
        let mut word = String::new();
        for code in w.split_whitespace() {
            word.push(MORSE.iter().find(|(_, m)| *m == code)?.0);
        }
        out.push(word);
    }
    Some(out.join(" ").into_bytes())
}

fn morse_encode(input: &[u8]) -> Result<Vec<u8>, String> {
    let s = std::str::from_utf8(input).map_err(|_| "morse needs UTF-8 text")?;
    let mut words = Vec::new();
    for w in s.split_whitespace() {
        let mut codes = Vec::new();
        for c in w.chars() {
            let up = c.to_ascii_uppercase();
            let code = MORSE.iter().find(|(ch, _)| *ch == up).ok_or_else(|| format!("no Morse code for {:?}", c))?;
            codes.push(code.1);
        }
        words.push(codes.join(" "));
    }
    Ok(words.join(" / ").into_bytes())
}

// ---------- classical ciphers ----------

fn caesar(input: &[u8], shift: u8) -> Vec<u8> {
    input
        .iter()
        .map(|&b| match b {
            b'a'..=b'z' => b'a' + (b - b'a' + shift) % 26,
            b'A'..=b'Z' => b'A' + (b - b'A' + shift) % 26,
            _ => b,
        })
        .collect()
}

fn rot47(input: &[u8]) -> Vec<u8> {
    input.iter().map(|&b| if (33..=126).contains(&b) { 33 + (b - 33 + 47) % 94 } else { b }).collect()
}

fn atbash(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&b| match b {
            b'a'..=b'z' => b'z' - (b - b'a'),
            b'A'..=b'Z' => b'Z' - (b - b'A'),
            _ => b,
        })
        .collect()
}

fn reverse(input: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(input).ok()?;
    Some(s.chars().rev().collect::<String>().into_bytes())
}

// ---------- JWT (view only) ----------

fn jwt_view(input: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(trim(input)).ok()?;
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let decode_json = |p: &str| -> Option<serde_json::Value> {
        let raw = b64_decode(p.as_bytes(), B64URL)?;
        serde_json::from_slice::<serde_json::Value>(&raw).ok().filter(|v| v.is_object())
    };
    let header = decode_json(parts[0])?;
    header.get("alg")?;
    let payload = decode_json(parts[1])?;
    let mut out = String::from("JWT (decoded only — signature NOT verified, do not trust these claims)\n");
    out.push_str("header: ");
    out.push_str(&serde_json::to_string_pretty(&header).ok()?);
    out.push_str("\npayload: ");
    out.push_str(&serde_json::to_string_pretty(&payload).ok()?);
    for claim in ["iat", "nbf", "exp"] {
        if let Some(t) = payload.get(claim).and_then(|v| v.as_i64()) {
            out.push_str(&format!("\n{}: {}", claim, unix_to_utc(t)));
        }
    }
    out.push_str(&format!("\nsignature: {} chars (not checked)", parts[2].len()));
    Some(out.into_bytes())
}

/// Format a Unix timestamp as an ISO-8601 UTC string (no external crates).
pub fn unix_to_utc(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
}
