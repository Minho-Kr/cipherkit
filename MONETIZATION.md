# Monetization — cipherkit

## English

**Who pays:** security analysts and SOC teams triaging suspicious strings in logs and phishing mails, penetration testers and CTF players, support/integration engineers who keep meeting encoded values in configs, URLs and tokens, and teachers running security classes.

**Model:** free CLI (all decoders, auto search, explain, encode) + paid **cipherkit Pro** one-time license (Gumroad or itch.io), with an optional team license. GitHub Sponsors for people who just want to support it.

**Suggested price:** Pro USD 15–25 one-time per user; team pack USD 99–149. Check the store's current fees before fixing the price.

**Pro ideas:**
1. Desktop GUI / browser-extension-style window: paste a string, see the decoding tree live, click any node to branch from it.
2. More layers: gzip/zlib/bzip2 inside base64, XOR with single-byte key search, Vigenère with key-length analysis, UUencode, Ascii85, punycode.
3. Batch mode for log files (decode every suspicious token in a file and export a CSV/HTML report), plus custom wordlists for other languages (Japanese, Chinese, German…).

**To do before launch (your steps):**
- [ ] Decide which features stay free and which go to Pro; add a license-key check only to the Pro build.
- [ ] Build release binaries for Windows, macOS (Intel + Apple Silicon) and Linux; sign them if possible.
- [ ] Create the product page with the README examples and a short GIF of `--explain`.
- [ ] Check the store's current fees, tax/VAT handling and payout rules for Korea.
- [ ] Write a short EULA for Pro (the LICENSE file covers the source only).
- [ ] Set up a support email and an issue form.

## 한국어

**누가 돈을 내나요:** 로그와 피싱 메일 속 수상한 문자열을 분류하는 보안 분석가와 SOC 팀, 모의해킹 전문가와 CTF 참가자, 설정·URL·토큰에서 인코딩된 값을 자주 만나는 지원/통합 엔지니어, 보안 수업을 하는 강사예요.

**모델:** 무료 CLI(모든 디코더, 자동 탐색, explain, encode) + 유료 **cipherkit Pro** 일회성 라이선스(Gumroad 또는 itch.io), 팀 라이선스는 선택이에요. 그냥 응원하고 싶은 분을 위해 GitHub Sponsors도 열어 둬요.

**추천 가격:** Pro 사용자당 일회성 15–25달러, 팀 팩 99–149달러. 가격을 확정하기 전에 스토어의 현재 수수료를 꼭 확인하세요.

**Pro 아이디어:**
1. 데스크톱 GUI: 문자열을 붙여 넣으면 디코딩 트리를 실시간으로 보여 주고, 아무 노드나 클릭해서 그 지점부터 다시 탐색해요.
2. 더 많은 레이어: base64 안의 gzip/zlib/bzip2, 1바이트 키 XOR 탐색, 키 길이 분석이 있는 비즈네르, UUencode, Ascii85, punycode.
3. 로그 파일 일괄 모드(파일 속 수상한 토큰을 모두 디코딩해 CSV/HTML 보고서로 내보내기)와 다른 언어(일본어, 중국어, 독일어 등)용 사용자 단어 목록.

**출시 전에 할 일 (직접 하실 단계):**
- [ ] 무료로 남길 기능과 Pro에 넣을 기능을 정하고, Pro 빌드에만 라이선스 키 확인을 넣으세요.
- [ ] Windows, macOS(Intel + Apple Silicon), Linux용 릴리스 바이너리를 만들고, 가능하면 서명하세요.
- [ ] README 예시와 `--explain` 짧은 GIF로 상품 페이지를 만드세요.
- [ ] 스토어의 현재 수수료, 세금/VAT 처리, 한국 정산 규칙을 확인하세요.
- [ ] Pro용 짧은 EULA를 작성하세요(LICENSE 파일은 소스 코드만 다뤄요).
- [ ] 지원 이메일과 이슈 접수 양식을 준비하세요.
