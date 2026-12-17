# Testied 사이트 (testied.risconlabs.com)

SIMUL 22번째 판 Testied의 공개 사이트입니다. Testied는 병원 돌봄 사건(낙상, 신체보호대, 분만) 기록을 봉인하는 증거 원장 회사입니다. 정적 HTML·CSS·JS로 만들었고 Cloudflare Workers 정적 자산으로 배포합니다.

- 제품 기준: [PRODUCT.md](PRODUCT.md)
- 디자인 기준: [DESIGN.md](DESIGN.md)
- 원장 코드: 별도 비공개 엔진 저장소에 보관하며 이 저장소에는 포함하지 않습니다 (`evidence_seal.py`, `care_evidence_ledger_service.py`).
- 검토 보고서: 외부 비공개 검토 문서(`FEASIBILITY_REVIEW_DOLBOM_AMBIENT_2026-11-09_KO.md`)이며 이 저장소에 포함하지 않습니다.

## 구성

| 항목 | 경로 및 내용 |
|---|---|
| 영문 페이지 | `public/index.html` (기본 언어) |
| 한국어 페이지 | `public/ko/index.html` |
| 검증기 | `public/scripts/verifier.js` (SHA-256 사슬·Ed25519·체크포인트 검증과 위변조 시험) |
| 샘플 원장 | `public/data/sample-ledger.json` (봉인 코드·공개 시연 키·FreeTSA 합성 사건 4건) |
| 병실 삽화 | `public/scene/ward-room.webp` (World Labs 생성 합성 병실, 출처는 `.json` 기록) |
| 글꼴 | `public/fonts/` (OFL 글꼴: Public Sans, Red Hat Mono, Pretendard) |
| 보안 헤더 | `public/_headers` (CSP와 캐시 헤더, 인라인 스크립트 미사용) |
| Phase 13 | `data/phase13/` (Merkle dossier, FreeTSA 앵커, 릴리스 매니페스트, 검증 보고서) |
| 검증 도구 | `tools/phase/` (브리지·Merkle 릴리스·JS/Python 동치·Z3·레드팀 스크립트) |
| 테스트 | `tests/` (원장 핵심·오프라인 검증기·병실 다운로드 자동 테스트 및 벡터) |
| 배포 설정 | `wrangler.json` (Worker `testied`, 도메인 `testied.risconlabs.com`) |

## 미리보기

```bash
python3 -m http.server 8788 --bind 127.0.0.1 --directory public
```

## 배포 (대표님 승인 후에만)

```bash
npx wrangler@4 deploy
```

배포를 마치면 SIMUL 패밀리라인 공개 목록(`editions.json`)에서 `episode-22`의 `url`을 `https://testied.risconlabs.com`으로 갱신합니다.

## 샘플 원장 다시 만들기

```bash
uv run --python 3.11 --with cryptography --with asn1crypto python tools/make_sample_ledger.py
```

- 공개 시연 키 파일(`demo-signing.pem`)은 사이트 저장소 바깥의 로컬 비공개 경로에 보관하며, 암호는 공개 시연용 `testied-public-demo`입니다.
- 스크립트는 해당 시연 키를 재사용합니다. 키를 새로 만들면 영문·한국어 페이지의 "이 사이트 없이 검증하는 방법" 공개키와 지문도 함께 고쳐야 합니다.
- 원장 서비스는 사건 발생 후 120초 이내 기록 여부를 검사합니다. 따라서 스크립트가 실제 시간 흐름대로 기록해 약 1분이 걸립니다.

## 캡처

```bash
node tools/capture.mjs
```

미리보기 서버가 켜진 상태에서 실행합니다. Chrome 기기 에뮬레이션으로 Git에 추적되지 않는 로컬 출력 폴더(`.impeccable/review/`)에 데스크톱·모바일, 영문·한국어 전체 화면을 저장합니다.

## 원칙

- 고객·인증·임상 성과는 없으므로 적지 않습니다. 가격은 2026-11-09 대표님 확정값(병상당 월 9,900원 / 분만실당 월 39만원 / 엔터프라이즈 견적)만 씁니다. 수치는 날짜가 붙은 측정값이거나 '계획/목표'로 표시합니다.
- 의료기기 인허가 상태는 확정되지 않았습니다. "기록 봉인 소프트웨어로 설계"라는 표현만 씁니다.
- World Labs 생성 이미지는 삽화로만 쓰고 어떤 검증에도 쓰지 않습니다.
