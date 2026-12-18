[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# cipherkit — paste any mystery string, get it decoded automatically

cipherkit takes a string you don't recognise (from a log, a config file, a CTF puzzle, an email header) and works out what it is. It tries every decoder it knows, follows chains of encodings several layers deep, and ranks the results by how much they look like real text — English *and* Korean. You get the plaintext plus the exact chain that produced it, like `hex -> rot13 -> base64 -> text`.

## Killer features

- **Automatic multi-layer decoding.** A breadth-first search explores chains of decoders (default depth 5) and scores every distinct result with a plausibility model: printable ratio, an English word list, a character-bigram model trained at startup, and Hangul syllable detection so Korean plaintext scores as well as English. Shorter chains win ties; cipher steps (ROT13, Caesar…) must clearly improve readability to be believed.
- **`--explain`.** For every step of the winning chain you see why that decoder matched, the size and plausibility before/after, the best final result reachable through the step, and the top 3 alternatives that were possible at that point — plus the top 3 alternative results overall.
- **Encode mode and JSON for scripts.** Build test data with `cipherkit encode --chain base64,rot13,hex "text"`; get machine-readable output with `--json` (chain, plausibility, rank, output, hex for binary results).

## Features

- Decoders (all written from scratch): base64 (standard and URL-safe), base32, base58, hex (spaced, `0x`, `\x`, `:` separated), URL percent-encoding, HTML entities (named + numeric), quoted-printable, binary / octal / decimal byte lists, Morse, ROT13, ROT47, Caesar (all 25 shifts), Atbash, reversed text.
- JWT header/payload view — decode only, clearly labelled "signature NOT verified", with `iat`/`nbf`/`exp` shown as UTC dates. cipherkit never signs or verifies tokens.
- Input from an argument, `--file`, or stdin.
- `--quiet` prints only the decoded output; `decode --chain hex,base64` skips the search and applies decoders you name.
- `cipherkit score "text"` shows the plausibility breakdown; `cipherkit list` shows all codecs.
- No network access, no telemetry. Single binary, pure Rust, works on Windows, macOS and Linux.

## Install

```sh
cargo build --release
# binary: target/release/cipherkit  (target\release\cipherkit.exe on Windows)
```

## Usage

```sh
cipherkit "SGVsbG8gd29ybGQ="
```
```
Best: base64 -> text  (plausibility 0.98)
----
Hello world
----
```

Build a three-layer sample, then let cipherkit unpeel it and explain itself:

```sh
cipherkit encode --chain base64,rot13,hex "Meet me at the north gate at noon" > layered.txt
cipherkit --file layered.txt --explain
```
```
Best: hex -> rot13 -> base64 -> text  (plausibility 1.00)
----
Meet me at the north gate at noon
----

Why this chain:
  1. hex: only hex digits (optionally spaced / 0x / \x / ':' separated), even length
     88 -> 44 bytes, plausibility 0.361 -> 0.158, best final result through this step 0.76
     instead: reverse          best reachable 0.161 869323f686f4051757f464d4033523d447474517…
     instead: caesar-9         best reachable 0.119 474r497971504w674u464w7571504w306v544874…
     instead: caesar-25        best reachable 0.119 474b497971504g674e464g7571504g306f544874…
  2. rot13: ROT13 letter rotation; kept because the chain through it scores best
  ...
  3. base64: only A-Z a-z 0-9 + / characters with valid '=' padding and zero tail bits
     44 -> 33 bytes, plausibility 0.065 -> 1.0, best final result through this step 0.76

Top alternatives overall (rank = plausibility minus chain penalties)
  2. 0.36  (input as-is) -> text              474a497971504f674d464f7571504f306e5448746f7a39…
  3. 0.21  hex -> caesar-1 -> text            FIHxpONfLENtpON0mSGsny9kpSssL2R0LENtpONgn29g
```

Korean works too:

```sh
cipherkit -q "7JWI64WV7ZWY7IS47JqULCDruYTrsIAg66mU7Iuc7KeA7J6F64uI64uk"
# 안녕하세요, 비밀 메시지입니다
```

More examples:

```sh
cipherkit "Wkh vhfuhw phvvdjh lv kxqwhu2"        # caesar-3 -> The secret message is hunter2
cipherkit ".... . .-.. .-.. --- / .-- --- .-. .-.. -.."   # morse -> HELLO WORLD
cipherkit "&lt;b&gt;Fish &amp; Chips&lt;/b&gt;"   # html -> <b>Fish & Chips</b>
echo -n "Uryyb sebz fgqva" | cipherkit -q        # Hello from stdin
cipherkit --json --top 1 "SGVsbG8gZnJvbSBhIGZpbGU="
cipherkit decode --chain hex,base64 61476b3d      # hi
cipherkit encode --chain base64,hex --json "hi"   # includes "decode_with": ["hex","base64"]
```

Options: `--depth N` (layers to search, default 5), `--top N` (alternatives to list), `--max-nodes N` (search cap), `--json`, `--quiet`, `--explain`, `--file PATH`.

The plausibility score is a heuristic. Very short strings, non-English Latin-script text and random binary data can be ranked wrongly — check the alternatives list when the result is marked medium or low confidence.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any contribution you submit for inclusion in this project, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
