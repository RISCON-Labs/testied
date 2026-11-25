# Testied 로컬 수정 근거 · Claude Code · 2026-11-13 KST

작성 모델: `claude-fable-5-2`. 운영 배포는 하지 않았습니다. 운영은 `0.1.1.1` 그대로입니다.
기준은 Codex 인수인계 문서 `/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/CLAUDE-HANDOFF-20261113.md`의 "막다른 길" 두 항목입니다.

## 참고한 기준 (대표님 지시: git의 gstack 스킬, Meta Astryx, Anthropic skills)

| 출처 | 고정 커밋 | 이번 작업에 적용한 것 |
|---|---|---|
| `garrytan/gstack` `/qa`, `/review` 체크리스트 | `b9bbc31c` | 재현 → 실패하는 회귀 테스트 → 최소 수정 → 원래 재현과 인접 정상 흐름 재확인. 발견을 한 줄이 아닌 결함 유형으로 보고 같은 패턴을 훑음 |
| `meta/astryx` `docs/design/system-states.md` | `a7960e2c` | 오류 상태의 의미는 다른 표시로 바뀌지 않는다(DR4). 보조 문구는 원인과 다음 행동을 설명하고 해당 칸에 붙어 있어야 한다. 상태 표시는 색만으로 구분하지 않는다(DR2) |
| `anthropics/skills` `frontend-design`, `webapp-testing` | `2c5958ec` | 오류 문구는 무슨 일이 있었는지 모호하지 않게 쓴다. 렌더된 화면을 확인한 뒤 조작한다 |

## 문제 1. 3D 최고 화질: 실패 뒤 늦은 진행률이 재시도 문구를 덮음

**재현 입력** (ego-browser, 실제 3D 화면 `/room/?room=ward&lang=ko|en`, 데스크톱 2304×1128)
- 로컬 서버가 `ward-room-full.1.spz`의 첫 요청에 HTTP 500을 주고, `ward-room-full.0.spz`(14,658,973바이트)는 0.6초마다 10%씩 천천히 보냄.
- "최고 화질로 보기 / Load highest detail" 버튼을 누르고 9초 동안 버튼 문구와 `disabled`의 모든 변화를 기록.

**기대 결과**: 실패 직후 "받지 못했습니다. 다시 시도 / Did not load. Try again"가 표시되고, 다시 누를 때까지 그대로 유지된다. 실패한 시도의 남은 요청은 중단된다.

| | 수정 전 (운영 0.1.1.1과 같은 코드) | 수정 후 |
|---|---|---|
| 한국어 버튼 | 0.47초에 재시도 문구 → 이후 28번 바뀌어 **"내려받는 중… 50%"에서 멈춤**, 버튼은 눌리는 상태 | 0.60초에 재시도 문구, 이후 변화 0번 |
| 영어 버튼 | 0.11초에 재시도 문구 → 이후 34번 바뀌어 **"Downloading… 50%"에서 멈춤** | 0.13초에 재시도 문구, 이후 변화 0번 |
| 남은 조각 | 서버가 14.7MB를 끝까지 전송 ("delivered in full") | 브라우저가 0%에서 연결을 끊음 ("connection closed by the browser at 0%") |
| 기존 화면 | 500k 화질 유지 | 500k 화질 유지 (`stage.dataset.detail = "500k"`) |
| 다시 누름 | (확인 안 함) | 0%부터 단조 증가 → "구성하는 중… / Building…" → "최고 화질 / Highest detail", `detail = "full"` |

**원인**: `public/scripts/room3d.js`의 `fetchBytes`가 조각들을 `Promise.all`로 받는데, 한 조각이 실패해도 다른 조각의 읽기 루프가 계속 돌며 `onProgress`를 호출했습니다. 첫 다운로드용 `downloadAll`에는 0.1.0.0에서 중단 처리가 들어갔지만 같은 구조의 `fetchBytes`에는 빠져 있었습니다.

**수정** (`public/scripts/room3d.js` `fetchBytes`만 변경)
- 시도마다 `AbortController`를 만들고 각 `fetch`에 `signal`을 넘깁니다.
- 어느 조각이든 실패하면 `controller.abort()`로 나머지 요청을 끊고 오류를 다시 던집니다.
- 읽기 루프는 중단된 뒤에 도착한 청크를 버리고(`throw`), 진행률을 보고하지 않습니다.

## 문제 2. TSA nonce만 다를 때 "다른 기록을 가리킵니다"로 표시

**재현 입력** (ego-browser, 메인 페이지 영문 `/`·한국어 `/ko/`의 병동 검증 표)
- `/data/sample-ledger.json` 원문에서 2번 기록의 `tsa_nonce` 마지막 한 자리만 바꿈 (`6949643922896563890` → `…891`). 다른 바이트는 그대로.
- 같은 방식으로 체크포인트의 `tsa_nonce`만 바꿈 (`6427881509602351254` → `…255`).
- 브라우저에서 `verifyChain` 결과도 함께 읽음: 2번 기록 `hashOk=true, linkOk=true, sigOk=true, token.bound=true, token.nonceOk=false`.

**기대 결과**: 시점확인이 그 기록(체크포인트)을 가리키는 것은 맞고 nonce가 다르다는 원인이 한영 화면에 각각 드러난다.

| 경우 | 수정 전 | 수정 후 (영문 / 한국어) |
|---|---|---|
| 2번 기록 nonce만 다름 | Fails · "Names a different record." / 실패 · "다른 기록을 가리킵니다." | "Names this record, but its one-time number (nonce) differs from the one stored in the ledger." / "이 기록을 가리키지만, 토큰의 일회용 값(nonce)이 원장에 저장된 값과 다릅니다." |
| 체크포인트 nonce만 다름 | Fails · "Names a different record." / 실패 · "다른 기록을 가리킵니다." | "Its time stamp names this checkpoint, but the one-time number (nonce) differs from the one stored in the ledger." / "시점확인은 이 체크포인트를 가리키지만, 토큰의 일회용 값(nonce)이 원장에 저장된 값과 다릅니다." |

**같은 유형으로 함께 고친 것** (같은 식에서 다른 원인의 문구를 빌려 쓰던 자리)
- 토큰을 읽을 수 없는 경우(`parsed=false`)도 "다른 기록을 가리킵니다"였음 → "The time stamp cannot be read." / "시점확인 토큰을 읽을 수 없습니다."
- 체크포인트의 시점확인이 다른 내용을 가리키는 경우 → "Its time stamp names a different checkpoint." / "시점확인이 다른 체크포인트를 가리킵니다."
- 다른 키로 서명된 체크포인트는 "Checkpoint signature invalid."였음 → 기록 행과 같은 "Signed by an unknown key." / "알 수 없는 키로 서명됐습니다."
- 체크포인트 칸의 실패 사유가 "실패" 옆에 끼어 좁은 화면에서 3줄로 접힘 → 기록 칸처럼 "실패" 아래에 표시 (`public/styles/site.css`, 체크포인트 칸의 `.no`만).

**수정**
- `public/scripts/ledger-core.js`: 순수 함수 `tokenFailure(token)`(`unreadable`·`other`·`nonce`·`late`·`null`)와 `checkpointFailure(checkpoint)`(`key`·`signature`·`match`·시점확인 사유·`null`)를 추가. 판정 규칙(`ok`, `valid`, `fullyTimeAttested`)은 바꾸지 않았습니다.
- `public/scripts/verifier.js`: 위 사유를 문구로 옮기는 표 `whyToken`, `whyCheckpoint`를 사용. 사유의 우선순위는 기존과 같습니다(읽기 불가 → 다른 내용 → nonce → 지연).
- `public/index.html`, `public/ko/index.html`의 `tw-strings`에 문구 4개씩 추가. 한국어 글꼴 서브셋을 다시 만들었습니다(`pretendard-ko-649d4120b6.woff2`).

## 회귀 테스트 (입력 → 기대 결과)

수정 전에 먼저 작성해 실패를 확인했습니다. 기록: `/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/red-before-fix.log` (56개 중 4개 실패, 정상 경로 테스트는 통과).

`tests/room-download.test.mjs` (신규 4개, `room3d.js` 원문에서 `fetchBytes`를 꺼내 대본대로 응답하는 `fetch`로 실행)

| 입력 | 기대 결과 |
|---|---|
| 두 조각이 섞여 도착 | 요청한 순서로 이어 붙고 진행률이 1에 도달, 요청은 취소되지 않음 |
| 한 조각이 2/8바이트를 보낸 뒤 다른 조각이 HTTP 500 | `/bad.spz: 500`으로 실패, 살아 있던 요청의 `signal.aborted = true`, 그 뒤 도착한 청크로 진행률이 늘지 않음(`[0.25]` 유지) |
| 한 조각이 스트리밍 중 끊김 | 같은 방식으로 실패·취소, 진행률 `[0.125]` 유지 |
| 실패한 시도의 스트림이 재시도 도중 깨어남 | 재시도는 `[1,2,3,4]`를 받고 진행률 `[0.5, 1]`, 실패한 시도는 아무것도 보고하지 않음 |

`tests/ledger-core.test.mjs` (신규 1개, 공개 표본 `sample-ledger.json`을 한 군데씩 바꿔 실제 `verifyChain`으로 판정)

| 표본에 가한 변경 | 2번 기록 시점확인 사유 | 체크포인트 사유 |
|---|---|---|
| 없음 | `null` | `null` |
| 2번 기록 `tsa_nonce` +1 | `nonce` | `null` |
| 2번 기록 내용 수정 | `other` | `null` |
| 2번 기록 토큰을 `"AAAA"`로 | `unreadable` | `null` |
| 2번 기록 토큰 없음 | `null` | `null` |
| 체크포인트 `tsa_nonce` +1 | `null` | `nonce` |
| 체크포인트에 1번 기록의 토큰 | `null` | `other` |
| 체크포인트 토큰을 `"AAAA"`로 | `null` | `unreadable` |
| 체크포인트 서명 키를 다른 키로 | `null` | `key` |
| 체크포인트 서명 한 글자 변경 | `null` | `signature` |
| 키 없이 해시 재계산 | `other` | `match` |
| 키 보유자 재작성 표본의 늦은 기록 | `late` | (확인 대상 아님) |

`tools/check_site.mjs` (신규 검사 6개): 한영 `tw-strings` 키가 같음, `verifier.js`가 쓰는 문구 키가 한영 모두 정의됨, 시점확인·체크포인트의 모든 실패 사유에 문구가 있음, nonce 불일치 문구가 다른 사유 문구와 다르고 "nonce"를 포함함.

**검사가 실제로 잡는지 확인** (코드를 일부러 망가뜨린 뒤 원복, 파일 해시로 원복 확인)

| 망가뜨린 것 | 잡은 검사 |
|---|---|
| `verifier.js`에서 `nonce: S.whyTokenNonce` 삭제 | 관문 "every time-stamp failure reason has its own wording" |
| 한국어 `whyCpTokenNonce` 문구 삭제 | 관문 "en and ko define the same ward wording keys" |
| `fetch`에서 `signal` 삭제 | 테스트 2개 실패 |
| 중단 뒤 청크를 버리는 줄 삭제 | 테스트 3개 실패 |
| `ledger-core.js`에서 nonce 사유 줄 삭제 | 테스트 "a failed time stamp or checkpoint is explained by its own cause" |

## 검증 결과

- `node tools/check_site.mjs`: 128개 통과 (기존 122 + 신규 6).
- `node --test tests/`: 56개 통과 (기존 51 + 신규 5).
- Python 독립 검증기 테스트: 22개 통과 (검증기는 변경하지 않음).
- ego-browser, 결함 주입 서버: 위 두 표의 수정 후 결과. 인접 흐름도 한영에서 확인: 공개 표본 4건 검증됨 → 2번 기록 수정 시 "다른 기록을 가리킵니다" 유지 → 키 없이 재계산 시 3행 "다른 기록" + 체크포인트 "사슬의 끝이 체크포인트와 다릅니다" → 키 보유자 재작성 시 "작성 74~75분 후에 발급" → 원본 복원 시 다시 검증됨. 표에 "undefined"가 보이지 않음.
- ego-browser, 1440×900과 390×844: nonce 문구가 표와 카드 안에서 줄바꿈되고 가로 넘침 없음.
- ego-browser, `wrangler dev`(`_headers` 보안 정책 적용): 메인 페이지 대화창으로 병실을 열어 결함 없이 "최고 화질 / Highest detail"까지 도달 (한영).
- 운영과의 차이: `public/` 6개 파일의 diff가 위 변경만 포함함 (`/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/changes-public.diff`).

## 확인하지 않은 것, 남긴 것

- 운영 배포. `VERSION`(0.1.1.1)과 `_headers`의 버전은 그대로이고, `CHANGELOG.md`에는 "미배포" 항목으로 적었습니다.
- 토큰 안에 nonce가 없고 원장에만 있는 경우: 브라우저는 실패, 독립 검증기는 미완료(`incomplete`)로 다르게 판정합니다. 실제 표본으로 재현한 것이 아니고 판정 규칙에 해당하므로 바꾸지 않았습니다.
- Safari·Firefox에서의 3D 다운로드 중단 동작은 확인하지 않았습니다(Chromium 계열 ego-browser만 사용).
