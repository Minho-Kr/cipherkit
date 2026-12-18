use cipherkit::codecs::unix_to_utc;
use cipherkit::search::{decode_chain, encode_chain};
use cipherkit::{all_codecs, find_codec, plausibility, search, Kind, SearchOptions};

fn codec(name: &str) -> cipherkit::Codec {
    find_codec(name).unwrap_or_else(|| panic!("codec {} missing", name))
}

fn chain(names: &[&str]) -> Vec<cipherkit::Codec> {
    names.iter().map(|n| codec(n)).collect()
}

#[test]
fn every_codec_round_trips() {
    for c in all_codecs() {
        let sample: &[u8] = match c.name.as_str() {
            "jwt" => continue,
            "morse" => b"SOS HELP 123",
            "url" | "html" | "quoted-printable" => "Fish & Chips <cost> = 5€, 안녕!".as_bytes(),
            _ => "Meet me at the old bridge, 9pm! 비밀".as_bytes(),
        };
        let enc = c.encode(sample).unwrap_or_else(|e| panic!("{} encode failed: {}", c.name, e));
        let dec = c.decode(&enc).unwrap_or_else(|| panic!("{} could not decode its own output {:?}", c.name, enc));
        assert_eq!(dec, sample, "round trip failed for {}", c.name);
    }
}

#[test]
fn known_test_vectors() {
    assert_eq!(codec("base64").encode(b"foobar").unwrap(), b"Zm9vYmFy");
    assert_eq!(codec("base32").encode(b"foobar").unwrap(), b"MZXW6YTBOI======");
    assert_eq!(codec("base58").encode(b"hello world").unwrap(), b"StV1DL6CwTryKyV");
    assert_eq!(codec("hex").decode(b"0x68 0x69").unwrap(), b"hi");
    assert_eq!(codec("hex").decode(b"\\x68\\x69").unwrap(), b"hi");
    assert_eq!(codec("rot47").encode(b"Hello").unwrap(), b"w6==@");
    assert_eq!(codec("atbash").encode(b"abcXYZ").unwrap(), b"zyxCBA");
    assert_eq!(codec("caesar-3").decode(b"Khoor").unwrap(), b"Hello");
    assert_eq!(codec("morse").decode(b"... --- ...").unwrap(), b"SOS");
    assert_eq!(codec("binary").decode(b"0100100001101001").unwrap(), b"Hi");
    assert_eq!(codec("octal").decode(b"\\110\\151").unwrap(), b"Hi");
    assert_eq!(codec("html").decode(b"&lt;3 &#x41;&#66;").unwrap(), b"<3 AB");
}

#[test]
fn strict_decoders_reject_non_matching_input() {
    assert!(codec("base64").decode(b"hello world!").is_none());
    assert!(codec("hex").decode(b"abc").is_none());
    assert!(codec("url").decode(b"no escapes here").is_none());
    assert!(codec("decimal").decode(b"300 12").is_none());
    assert!(codec("morse").decode(b"plain words").is_none());
    assert!(codec("base58").decode(b"0OIl").is_none());
}

#[test]
fn aliases_resolve() {
    assert_eq!(codec("b64").name, "base64");
    assert_eq!(codec("caesar3").name, "caesar-3");
    assert_eq!(codec("caesar-13").name, "rot13");
    assert_eq!(codec("QP").name, "quoted-printable");
    assert!(find_codec("caesar-26").is_none());
    assert!(find_codec("nope").is_none());
}

fn assert_discovers(plain: &str, enc_chain: &[&str]) {
    let encoded = encode_chain(plain.as_bytes(), &chain(enc_chain)).unwrap();
    let r = search(&encoded, &SearchOptions::default());
    let best = r.ranked[0];
    let expected: Vec<String> = enc_chain.iter().rev().map(|n| codec(n).name).collect();
    assert_eq!(String::from_utf8_lossy(&r.nodes[best].data), plain, "wrong plaintext for {:?}", enc_chain);
    assert_eq!(r.chain_names(best), expected, "wrong chain for {:?}", enc_chain);
}

#[test]
fn discovers_three_layer_chains() {
    assert_discovers("The quick brown fox jumps over the lazy dog", &["rot13", "base64", "hex"]);
    assert_discovers("Meet me at the north gate tomorrow at noon", &["caesar-7", "base32", "base64"]);
    assert_discovers("비밀 회의는 내일 정오에 열립니다", &["url", "base64", "reverse"]);
    assert_discovers("please send the report before friday", &["base58", "rot47", "binary"]);
}

#[test]
fn chain_label_reads_naturally() {
    let encoded = encode_chain(b"hello there, this is a test", &chain(&["rot13", "base64"])).unwrap();
    let r = search(&encoded, &SearchOptions::default());
    assert_eq!(r.chain_label(r.ranked[0]), "base64 -> rot13 -> text");
    // explain data: the winning step has a reason and there were alternatives at the first step
    let path = r.path(r.ranked[0]);
    assert_eq!(path.len(), 2);
    assert!(!r.codecs[r.nodes[path[0]].codec.unwrap()].describe().is_empty());
    assert!(r.children(0).len() > 1);
}

#[test]
fn plain_text_stays_as_is() {
    let r = search(b"Nothing to decode here, just a normal sentence.", &SearchOptions::default());
    assert_eq!(r.ranked[0], 0, "root should win for plain text");
}

#[test]
fn korean_text_scores_high() {
    let ko = "안녕하세요. 오늘 회의는 세 시에 시작합니다.";
    let p = plausibility(ko.as_bytes());
    assert!(p.total > 0.85, "korean score {}", p.total);
    assert!(p.hangul_ratio > 0.9);
    let b64 = codec("base64").encode(ko.as_bytes()).unwrap();
    assert!(plausibility(&b64).total < 0.5);
    // mixed Korean + English is still plausible
    assert!(plausibility("API 서버 점검은 내일 오전에 진행됩니다".as_bytes()).total > 0.7);
    // invalid UTF-8 is not
    assert!(plausibility(&[0xff, 0xfe, 0x00, 0x91, 0x80]).total < 0.1);
}

#[test]
fn english_beats_its_ciphers() {
    let plain = b"attack the castle at dawn with the second army";
    let p = plausibility(plain).total;
    for name in ["rot13", "caesar-5", "atbash", "reverse"] {
        let c = codec(name).encode(plain).unwrap();
        assert!(plausibility(&c).total + 0.3 < p, "{} too plausible", name);
    }
}

#[test]
fn jwt_is_view_only_and_labelled() {
    let b64u = codec("base64url");
    // obviously fake token pieces
    let header = b64u.encode(br#"{"alg":"none","typ":"JWT"}"#).unwrap();
    let payload = b64u.encode(br#"{"sub":"fake-user-000","name":"Example Only","exp":1893456000}"#).unwrap();
    let token = format!("{}.{}.FAKE-SIGNATURE", String::from_utf8(header).unwrap(), String::from_utf8(payload).unwrap());
    let jwt = codec("jwt");
    assert_eq!(jwt.kind, Kind::Terminal);
    let view = String::from_utf8(jwt.decode(token.as_bytes()).unwrap()).unwrap();
    assert!(view.contains("NOT verified"));
    assert!(view.contains("fake-user-000"));
    assert!(view.contains("exp: 2030-01-01T00:00:00Z"));
    assert!(jwt.encode(b"x").is_err());
    let r = search(token.as_bytes(), &SearchOptions::default());
    assert_eq!(r.chain_names(r.ranked[0]), vec!["jwt"]);
}

#[test]
fn manual_chain_and_time_helper() {
    let enc = encode_chain(b"hi", &chain(&["base64", "hex"])).unwrap();
    assert_eq!(enc, b"61476b3d");
    assert_eq!(decode_chain(&enc, &chain(&["hex", "base64"])).unwrap(), b"hi");
    assert!(decode_chain(b"zz", &chain(&["hex"])).is_err());
    assert_eq!(unix_to_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(unix_to_utc(1_700_000_000), "2023-11-14T22:13:20Z");
}
