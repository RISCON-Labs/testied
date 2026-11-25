# Testied 0.1.1.2 배포 후보 · 2026-11-13 KST

작성 모델 `claude-fable-5-2`. 대표님이 "Deploy"로 배포를 요청했습니다. 직전 운영은 0.1.1.1(Worker `e5f63ebd-3779-49ee-b976-abd4ebbe72b9`, 트래픽 100%)입니다.

## 이번 배포에 들어가는 것

수정 내용과 재현 근거는 `handoff/claude-fix-20261113.md`에 있습니다. 그 문서는 버전을 올리기 전에 썼으므로 "미배포", "VERSION 0.1.1.1"이라고 적힌 부분은 이 문서가 대체합니다. 코드 변경은 그 뒤로 없습니다(아래 해시가 교차검증 때의 파일과 같음).

1. 3D 최고 화질 다운로드: 한 조각이 실패하면 나머지 요청을 중단하고 진행률을 더 보고하지 않습니다 (`public/scripts/room3d.js`).
2. 병동 검증 표: 시점확인·체크포인트 실패를 원인별 문구로 표시합니다 (`ledger-core.js`, `verifier.js`, 한영 `index.html`, `site.css`, 한국어 글꼴 서브셋).
3. 버전 표기: `VERSION`, `public/_headers`의 `X-Testied-Version`, `CHANGELOG.md` 제목을 0.1.1.2로 맞췄습니다. 이 세 곳 외에 버전 올림으로 바뀐 파일은 없습니다.

| 바뀐 배포 파일 | SHA-256 |
|---|---|
| `public/scripts/room3d.js` | `f64b37fdcea306e1…` |
| `public/scripts/ledger-core.js` | `8db2ac45f33c0a1e…` |
| `public/scripts/verifier.js` | `05bc5c1f9225a5eb…` |
| `public/styles/site.css` | `26938c467d748365…` |
| `public/index.html` | `7a92e5b189fae854…` |
| `public/ko/index.html` | `858302989f93768e…` |
| `public/_headers` | `8d6eabd6412c0880…` |
| `public/fonts/pretendard-ko-649d4120b6.woff2` | `649d4120b6d29b88…` |

배포 후 운영 응답과 대조할 전체 목록(45개 경로)은 `/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/release-0112/release-manifest.json`에 있습니다.

## 버전을 올린 뒤 다시 돌린 검사 (2026-11-13 12:16 KST)

| 명령 | 기대 결과 | 실제 결과 |
|---|---|---|
| `node tools/check_site.mjs` | 모두 통과, "site version 0.1.1.2 matches the public response header" 포함 | 128개 통과, 해당 항목 ok |
| `node --test tests/` | 실패 0 | 56개 통과, 실패 0 |
| `uv run --offline --quiet --python 3.11 --with cryptography --with asn1crypto python -B -m unittest discover -s tests -p test_offline_verifier.py` | OK | 22개 실행, OK |

## 앞선 교차검증 (같은 코드, 버전 올림 전)

- 실패 사유 문구: Aja `c6d26367-e1d0-4247-adaf-9439fe887bd0` PASS (Azure `gpt-5.4-mini`).
- 3D 다운로드: Aja `f91a84ed-afcb-4761-b030-f6b5d4972bfd` 보류(브라우저 근거 미첨부) 뒤 `fb6aa390-5dbd-41c2-bc3b-5d1be0845e3f` PASS.

## 배포 후 확인할 것

- 운영 응답의 `X-Testied-Version`이 0.1.1.2이고, 위 목록의 SHA-256이 로컬과 같다.
- Worker 새 버전이 트래픽 100%를 받는다.
- ego-browser로 운영 한영 화면: 병동 표본 4건 검증됨, 3D 병실의 최고 화질 다운로드에서 한 조각을 막았을 때 재시도 문구가 유지되고 다시 누르면 최고 화질에 도달, nonce만 바꾼 원장에서 새 문구 표시.
- 문제가 있으면 `npx wrangler rollback`으로 Worker `e5f63ebd-3779-49ee-b976-abd4ebbe72b9`(0.1.1.1)로 되돌립니다.
