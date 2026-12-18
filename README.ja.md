[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# cipherkit — 謎の文字列を貼り付けるだけで自動デコード

cipherkit は、ログや設定ファイル、CTF の問題、メールヘッダーなどで見かけた正体不明の文字列が何なのかを突き止めます。知っているすべてのデコーダーを試し、何層にも重なったエンコードをたどり、結果が本物の文章(英語と韓国語)らしいかどうかで順位を付けます。平文と、それを生み出した正確なチェーン(例: `hex -> rot13 -> base64 -> text`)が表示されます。

## キラー機能

- **自動マルチレイヤーデコード。** 幅優先探索でデコーダーのチェーンを探索し(既定の深さは 5)、異なる結果それぞれに「もっともらしさ」スコアを付けます。印字可能文字の割合、英単語リスト、起動時に学習する文字バイグラムモデル、ハングル音節の検出を組み合わせるので、韓国語の平文も英語と同じように高く評価されます。同点なら短いチェーンが勝ち、ROT13 やシーザーなどの暗号ステップは読みやすさを明確に改善した場合のみ採用されます。
- **`--explain`。** 選ばれたチェーンの各ステップについて、そのデコーダーが一致した理由、前後のサイズとスコア、そのステップ経由で到達できる最良の結果、その時点で可能だった上位 3 つの代替案を表示します。全体での上位 3 つの代替結果も表示します。
- **エンコードモードとスクリプト向け JSON。** `cipherkit encode --chain base64,rot13,hex "text"` でテストデータを作成でき、`--json` でチェーン・スコア・ランク・出力(バイナリなら hex)を機械可読な形で取得できます。

## 機能

- デコーダー(すべて自作): base64(標準・URL セーフ)、base32、base58、hex(空白・`0x`・`\x`・`:` 区切り対応)、URL パーセントエンコード、HTML エンティティ(名前・数値)、quoted-printable、2 進/8 進/10 進のバイト列、モールス信号、ROT13、ROT47、シーザー(全 25 シフト)、アトバシュ、逆順テキスト。
- JWT のヘッダー/ペイロード表示 — デコードのみで「signature NOT verified」と明示し、`iat`/`nbf`/`exp` は UTC 日時で表示します。cipherkit がトークンを署名・検証することはありません。
- 入力は引数、`--file`、標準入力から受け付けます。
- `--quiet` はデコード結果だけを出力し、`decode --chain hex,base64` は探索せずに指定したデコーダーを順に適用します。
- `cipherkit score "text"` でスコアの内訳を、`cipherkit list` で全コーデックを表示します。
- ネットワーク通信やテレメトリーは一切ありません。純 Rust の単一バイナリで、Windows・macOS・Linux で動作します。

## インストール

```sh
cargo build --release
# バイナリ: target/release/cipherkit  (Windows では target\release\cipherkit.exe)
```

## 使い方

```sh
cipherkit "SGVsbG8gd29ybGQ="
```
```
Best: base64 -> text  (plausibility 0.98)
----
Hello world
----
```

3 層にエンコードしたサンプルを作り、cipherkit に 1 層ずつはがして理由を説明させます:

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

韓国語にも対応しています:

```sh
cipherkit -q "7JWI64WV7ZWY7IS47JqULCDruYTrsIAg66mU7Iuc7KeA7J6F64uI64uk"
# 안녕하세요, 비밀 메시지입니다
```

その他の例:

```sh
cipherkit "Wkh vhfuhw phvvdjh lv kxqwhu2"        # caesar-3 -> The secret message is hunter2
cipherkit ".... . .-.. .-.. --- / .-- --- .-. .-.. -.."   # morse -> HELLO WORLD
cipherkit "&lt;b&gt;Fish &amp; Chips&lt;/b&gt;"   # html -> <b>Fish & Chips</b>
echo -n "Uryyb sebz fgqva" | cipherkit -q        # Hello from stdin
cipherkit --json --top 1 "SGVsbG8gZnJvbSBhIGZpbGU="
cipherkit decode --chain hex,base64 61476b3d      # hi
cipherkit encode --chain base64,hex --json "hi"   # includes "decode_with": ["hex","base64"]
```

オプション: `--depth N`(探索するレイヤー数、既定 5)、`--top N`(表示する代替案の数)、`--max-nodes N`(探索の上限)、`--json`、`--quiet`、`--explain`、`--file PATH`。

もっともらしさスコアはヒューリスティックです。非常に短い文字列、英語以外のラテン文字のテキスト、ランダムなバイナリでは順位を誤ることがあるため、medium または low confidence と表示された場合は代替案の一覧も確認してください。

## ライセンス

[Apache License 2.0](LICENSE-APACHE) または [MIT License](LICENSE-MIT) のいずれかを選んで利用できます。
