[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# cipherkit — 정체 모를 문자열을 붙여 넣으면 자동으로 풀어 줘요

cipherkit은 로그, 설정 파일, CTF 문제, 이메일 헤더 등에서 만난 알 수 없는 문자열이 무엇인지 알아내요. 알고 있는 모든 디코더를 시도하고, 여러 겹으로 감싼 인코딩도 따라가며, 결과가 실제 글처럼 보이는 정도(영어와 한국어 모두)로 순위를 매겨요. 평문과 함께 그 평문을 만든 정확한 체인(예: `hex -> rot13 -> base64 -> text`)을 보여 드려요.

## 핵심 기능

- **자동 다중 레이어 디코딩.** 너비 우선 탐색으로 디코더 체인을 탐색하고(기본 깊이 5), 서로 다른 결과마다 그럴듯함 점수를 매겨요. 출력 가능한 문자 비율, 영어 단어 목록, 시작할 때 학습하는 문자 바이그램 모델, 한글 음절 감지를 함께 써서 한국어 평문도 영어만큼 높은 점수를 받아요. 점수가 비슷하면 짧은 체인이 이기고, ROT13·카이사르 같은 암호 단계는 가독성을 확실히 높일 때만 채택돼요.
- **`--explain`.** 선택된 체인의 각 단계마다 그 디코더가 왜 맞았는지, 전후 크기와 점수, 그 단계를 거쳐 도달할 수 있는 최고 결과, 그 지점에서 가능했던 상위 3개 대안을 보여 줘요. 전체 결과 중 상위 3개 대안도 함께 나와요.
- **인코드 모드와 스크립트용 JSON.** `cipherkit encode --chain base64,rot13,hex "text"`로 테스트 데이터를 만들 수 있고, `--json`으로 체인·점수·순위·출력(바이너리면 hex)을 기계가 읽기 쉬운 형태로 받을 수 있어요.

## 기능

- 디코더(모두 직접 구현): base64(표준, URL-safe), base32, base58, hex(공백, `0x`, `\x`, `:` 구분 지원), URL 퍼센트 인코딩, HTML 엔티티(이름·숫자), quoted-printable, 2진/8진/10진 바이트 목록, 모스 부호, ROT13, ROT47, 카이사르(25가지 이동 전부), 아트배시, 뒤집힌 텍스트.
- JWT 헤더/페이로드 보기 — 디코딩만 하며 "signature NOT verified"라고 분명히 표시하고, `iat`/`nbf`/`exp`는 UTC 날짜로 보여 줘요. cipherkit은 토큰을 서명하거나 검증하지 않아요.
- 입력은 인자, `--file`, 표준 입력 중 하나로 받아요.
- `--quiet`는 디코딩 결과만 출력하고, `decode --chain hex,base64`는 탐색 없이 지정한 디코더를 순서대로 적용해요.
- `cipherkit score "text"`는 점수 내역을, `cipherkit list`는 모든 코덱을 보여 줘요.
- 네트워크 접속과 원격 측정이 전혀 없어요. 순수 Rust 단일 바이너리로 Windows, macOS, Linux에서 동작해요.

## 설치

```sh
cargo build --release
# 바이너리: target/release/cipherkit  (Windows에서는 target\release\cipherkit.exe)
```

## 사용법

```sh
cipherkit "SGVsbG8gd29ybGQ="
```
```
Best: base64 -> text  (plausibility 0.98)
----
Hello world
----
```

세 겹으로 인코딩한 샘플을 만든 다음, cipherkit이 한 겹씩 벗기고 이유를 설명하게 해 보세요:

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

한국어도 잘 돼요:

```sh
cipherkit -q "7JWI64WV7ZWY7IS47JqULCDruYTrsIAg66mU7Iuc7KeA7J6F64uI64uk"
# 안녕하세요, 비밀 메시지입니다
```

더 많은 예시:

```sh
cipherkit "Wkh vhfuhw phvvdjh lv kxqwhu2"        # caesar-3 -> The secret message is hunter2
cipherkit ".... . .-.. .-.. --- / .-- --- .-. .-.. -.."   # morse -> HELLO WORLD
cipherkit "&lt;b&gt;Fish &amp; Chips&lt;/b&gt;"   # html -> <b>Fish & Chips</b>
echo -n "Uryyb sebz fgqva" | cipherkit -q        # Hello from stdin
cipherkit --json --top 1 "SGVsbG8gZnJvbSBhIGZpbGU="
cipherkit decode --chain hex,base64 61476b3d      # hi
cipherkit encode --chain base64,hex --json "hi"   # includes "decode_with": ["hex","base64"]
```

옵션: `--depth N`(탐색할 레이어 수, 기본 5), `--top N`(보여 줄 대안 수), `--max-nodes N`(탐색 상한), `--json`, `--quiet`, `--explain`, `--file PATH`.

그럴듯함 점수는 휴리스틱이에요. 아주 짧은 문자열, 영어가 아닌 라틴 문자 텍스트, 무작위 바이너리는 순위가 틀릴 수 있으니, 결과에 medium 또는 low confidence 표시가 붙으면 대안 목록도 확인해 주세요.

## 라이선스

[Apache License 2.0](LICENSE-APACHE)과 [MIT 라이선스](LICENSE-MIT) 중 원하는 쪽을 골라 쓸 수 있어요.
