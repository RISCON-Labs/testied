# Testied 사이트 (testied.risconlabs.com)

SIMUL 22번째 판 Testied의 공개 사이트입니다. Testied는 병원 돌봄 사건(낙상, 신체보호대, 분만)의 기록을 봉인하는 증거 원장 회사입니다. 정적 HTML·CSS·JS로 만들었고 Cloudflare Workers 정적 자산으로 배포합니다.

- 제품 기준: `PRODUCT.md`
- 첫 화면 방향 계약: `.impeccable/surfaces/public-index-html.md`
- 원장 코드: `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/` (`evidence_seal.py`, `care_evidence_ledger_service.py`)
- 검토 보고서: `/Volumes/Dionyas/RE/worldlabs_bci_rea/FEASIBILITY_REVIEW_DOLBOM_AMBIENT_2026-11-09_KO.md`

## 구성

| 경로 | 내용 |
|---|---|
| `public/index.html` | 영문 페이지(기본 언어) |
| `public/ko/index.html` | 한국어 페이지 |
| `public/scripts/verifier.js` | 샘플 원장을 브라우저에서 재검증하는 검증기와 위변조 시험. 검증 항목: SHA-256 사슬, Ed25519 서명, 체크포인트 |
| `public/data/sample-ledger.json` | 실제 봉인 코드, 공개 시연 키, FreeTSA 토큰으로 만든 합성 사건 4건 |
| `public/scene/ward-room.webp` | World Labs API로 생성한 합성 병실(출처는 `.json` 사이드카에 기록) |
| `public/fonts/` | 직접 올린 글꼴(Public Sans, Red Hat Mono, Pretendard). 모두 OFL |
| `public/_headers` | CSP와 캐시 헤더. 인라인 스크립트를 쓰지 않습니다 |
| `wrangler.json` | Worker `testied`, 사용자 지정 도메인 `testied.risconlabs.com` |

## 미리보기

```bash
python3 -m http.server 8788 --bind 127.0.0.1 --directory public
```

## 배포 (대표님 승인 후에만)

```bash
npx wrangler@4 deploy
```

배포한 뒤에는 SIMUL 공개 목록(`~/riscon/.worktrees/simul-family-line/editions.json`)에서 episode-22의 `url`을 `https://testied.risconlabs.com`으로 바꿉니다.

## 샘플 원장 다시 만들기

```bash
uv run --python 3.11 --with cryptography --with asn1crypto python tools/make_sample_ledger.py
```

- 시연 키는 `~/.riscon/testied/demo-signing.pem`에 있으며, 사이트 밖에 둡니다. 암호는 공개 시연용 `testied-public-demo`입니다.
- 스크립트는 이 키를 다시 씁니다. 키를 새로 만들면 두 페이지의 "이 사이트 없이 검증하는 방법"에 적힌 공개키·지문도 함께 고쳐야 합니다.
- 원장 서비스는 사건 발생 후 120초 안에 기록하도록 검사합니다. 그래서 스크립트가 실제 시간 흐름대로 기록하며, 약 1분이 걸립니다.

## 캡처

```bash
node tools/capture.mjs
```

미리보기 서버가 켜져 있어야 합니다. Chrome 기기 에뮬레이션으로 `.impeccable/review/`에 데스크톱·모바일, 영문·한국어 전체 페이지를 저장합니다.

## 원칙

- 고객·인증·임상 성과는 없으므로 적지 않습니다. 가격은 2026-11-09 대표님 확정값(병상당 월 9,900원 / 분만실당 월 39만원 / 엔터프라이즈 견적)만 씁니다. 수치는 날짜가 붙은 측정값이거나 '계획/목표'로 표시합니다.
- 의료기기 인허가 상태는 확정되지 않았습니다. "기록 봉인 소프트웨어로 설계"라고만 씁니다.
- World Labs 생성 이미지는 삽화로만 쓰고, 어떤 검증에도 쓰지 않습니다.
