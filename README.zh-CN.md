[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# cipherkit — 粘贴任意神秘字符串，自动解码

cipherkit 能识别你在日志、配置文件、CTF 题目或邮件头里遇到的陌生字符串。它会尝试所有已知的解码器，逐层追踪多重编码，并按照结果看起来有多像真实文本(英文和韩文)进行排名。你会得到明文，以及生成它的确切解码链，例如 `hex -> rot13 -> base64 -> text`。

## 杀手级功能

- **自动多层解码。** 用广度优先搜索探索解码器链(默认深度 5)，并为每个不同的结果计算可信度分数:可打印字符比例、英文常用词表、启动时训练的字符二元组模型，以及韩文音节检测，因此韩文明文和英文一样能得到高分。分数相近时较短的链胜出;ROT13、凯撒等密码步骤只有在明显提高可读性时才会被采纳。
- **`--explain`。** 对获胜链的每一步，显示该解码器为何匹配、前后的大小和分数、经过这一步能得到的最佳最终结果，以及在该位置可行的前 3 个替代方案;同时显示全局前 3 个替代结果。
- **编码模式和供脚本使用的 JSON。** 用 `cipherkit encode --chain base64,rot13,hex "text"` 构造测试数据;用 `--json` 获取机器可读的输出(解码链、可信度、排名、输出，二进制结果附带 hex)。

## 功能

- 解码器(全部自行实现):base64(标准与 URL 安全)、base32、base58、hex(支持空格、`0x`、`\x`、`:` 分隔)、URL 百分号编码、HTML 实体(命名与数字)、quoted-printable、二进制/八进制/十进制字节列表、摩尔斯电码、ROT13、ROT47、凯撒(全部 25 种位移)、Atbash、反转文本。
- JWT 头部/载荷查看 — 仅解码，并明确标注 "signature NOT verified"，`iat`/`nbf`/`exp` 以 UTC 日期显示。cipherkit 从不签名或验证令牌。
- 输入可来自参数、`--file` 或标准输入。
- `--quiet` 只输出解码结果;`decode --chain hex,base64` 跳过搜索，按指定顺序应用解码器。
- `cipherkit score "text"` 显示分数明细，`cipherkit list` 列出全部编解码器。
- 无任何网络访问和遥测。纯 Rust 单一可执行文件，支持 Windows、macOS 和 Linux。

## 安装

```sh
cargo build --release
# 可执行文件: target/release/cipherkit  (Windows 上为 target\release\cipherkit.exe)
```

## 用法

```sh
cipherkit "SGVsbG8gd29ybGQ="
```
```
Best: base64 -> text  (plausibility 0.98)
----
Hello world
----
```

先构造一个三层编码的样本，再让 cipherkit 逐层剥开并解释原因:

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

韩文同样适用:

```sh
cipherkit -q "7JWI64WV7ZWY7IS47JqULCDruYTrsIAg66mU7Iuc7KeA7J6F64uI64uk"
# 안녕하세요, 비밀 메시지입니다
```

更多示例:

```sh
cipherkit "Wkh vhfuhw phvvdjh lv kxqwhu2"        # caesar-3 -> The secret message is hunter2
cipherkit ".... . .-.. .-.. --- / .-- --- .-. .-.. -.."   # morse -> HELLO WORLD
cipherkit "&lt;b&gt;Fish &amp; Chips&lt;/b&gt;"   # html -> <b>Fish & Chips</b>
echo -n "Uryyb sebz fgqva" | cipherkit -q        # Hello from stdin
cipherkit --json --top 1 "SGVsbG8gZnJvbSBhIGZpbGU="
cipherkit decode --chain hex,base64 61476b3d      # hi
cipherkit encode --chain base64,hex --json "hi"   # includes "decode_with": ["hex","base64"]
```

选项:`--depth N`(搜索层数，默认 5)、`--top N`(列出的替代方案数量)、`--max-nodes N`(搜索上限)、`--json`、`--quiet`、`--explain`、`--file PATH`。

可信度分数是一种启发式方法。非常短的字符串、非英语的拉丁字母文本以及随机二进制数据可能排名有误;当结果标注为 medium 或 low confidence 时，请查看替代列表。

## 许可

可任选 [Apache License 2.0](LICENSE-APACHE) 或 [MIT License](LICENSE-MIT) 使用。
