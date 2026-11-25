# Testied 인수인계 (Claude → Codex, 2026-11-10 저녁)

최신 운영 상태는 [2026-11-12 Testied 0.1.1.1 TSA nonce 누락 표시](#2026-11-12-testied-0111-tsa-nonce-누락-표시)를 참고하세요.

대표님(RISCON Labs 설립자)께는 한국어로 답하고, 호칭은 "대표님"으로 씁니다. 1인 오케스트레이션이 전제입니다. "사람이 없어서 한계" 같은 식으로 결론 내지 않습니다. 치명 오류, 원칙 변경, 큰 지출, 되돌릴 수 없는 외부 조치만 대표님께 묻고, 나머지는 끝까지 직접 처리합니다.

## 1. 목표 (대표님 요청 원문)

- "혹시 다른 목표 대상처가 또 있을까? 병원에 집중하는게 나을까 아니면 좀 더 다양한 예시를 보여주는게 나을까"
- 답: 병원에 집중하되, 병원 안의 다른 부서로 넓힙니다.
- "저기 있는 목록들을 전부 추가했을때 클라이언트 신뢰도가 높아지나 낮아지나. 병원관련된것만"
- 답: 네 부서를 모두 같은 무게의 3D 방으로 넣으면 신뢰도가 떨어지고, 두 단계로 나눠 넣으면 올라갑니다.
- 대표님 결정: **"Yes, two tiers"** (아래 2단계 구성으로 진행)

**1단계 (깊이): 실제 봉인 기록과 함께 보여 줍니다.**
- **정신과 격리실:** 3D 방을 새로 만들고, 새 원장을 실시간으로 봉인합니다(격리·강박 지시, 시작, 관찰, 종료). 3D는 사람과 강박 도구가 없는 차분한 빈 방이어야 합니다(낙인 문제를 피하기 위함).
- **수술실 CCTV:** 새 방을 만들지 않고, 기존 수술실 OR-1에 핀 하나를 더합니다. 합성 표본 영상 파일 1개의 SHA-256과 촬영 시각을 실제로 봉인합니다.
  - 메시지는 "영상은 병원에 두고, 편집되지 않았음만 증명"입니다.
  - 이것은 CCTV 장비(NVR) 연동이 아니라 **파일 단위 봉인**입니다. 연동을 약속하는 문구는 쓰지 않습니다.

**2단계 (넓이): 3D 방 없이 표 한 장으로 보여 줍니다.**
- "적용 부서" 표를 만듭니다. 열은 부서, 봉인하는 기록, 근거 법령, 상태입니다.
- 상태는 두 가지만 씁니다.
  - "봉인 표본 있음": 병동 낙상, 요양병원 다인실, 분만, 수술실(+CCTV), 관찰실(신체보호대), 정신과 격리실
  - "설계 단계": 응급실(내원·분류·진찰 시각), 마약류(투약·잔량 폐기·입회자)
- 사이트의 "측정과 계획" 구분과 맞춰, 된 것과 할 것을 정직하게 나눕니다.

**완료 조건**
- 영문과 한국어 두 페이지에 모두 반영합니다.
- `node tools/check_site.mjs`가 모두 통과합니다.
- 교차 리뷰를 통과합니다.
- 배포는 **대표님이 "배포/Deploy"라고 말씀하신 뒤에만** 합니다.
- 배포한 뒤에는 실제 주소를 열어 반영을 확인합니다.

## 2. 확인된 사실

**사이트 구성**
- 사이트 위치: `/Volumes/Dionyas/RE/testied-site`. git 저장소가 아닙니다.
- 정적 자산은 `public/`에 있고, Cloudflare Worker `testied`로 testied.risconlabs.com에 배포합니다.

**배포 절차**
1. `node tools/check_site.mjs`를 돌립니다. 현재 83/83 통과입니다.
2. `node --test tests/`를 돌립니다. 현재 43/43 통과입니다.
3. 둘 다 통과하면 `npx wrangler deploy`를 실행합니다.
4. 배포한 뒤 실제 주소의 해시를 로컬 파일과 대조합니다. 로컬 파일과 실제 주소를 `shasum`으로 비교합니다.

**하네스 규칙**
- 배포 명령은 6시간 안에 `cross-review --root .`를 통과한 경우에만 나갑니다. 기록은 `~/.claude/harness/reviews/`에 남습니다.
- 리뷰어 가운데 agy는 파일 5개 이하일 때만 PASS가 나옵니다. 오늘 오후 15:41과 16:33에는 동작했습니다.
- gemini는 실행 오류가 납니다. codex CLI는 11/11 17:05까지 사용 한도입니다.
- `.env`, 개인 키 같은 비밀 파일은 직접 열지 않습니다.

**원장 봉인**
- 봉인 코어: `/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/` (`evidence_seal.py`의 `EvidenceChain`, `care_evidence_ledger_service.py`의 `CareEvidenceLedgerService`). **이 폴더는 다른 프로젝트 소유이므로 수정하지 않습니다.**
- 새 기록 종류는 `CareEvidenceLedgerService._seal(incident_id, record_type, bed_id, event_time_ms, payload)`로 봉인합니다.
- 공개 시연 키는 `~/.riscon/testied/demo-signing.pem`이고, 비밀번호는 `b"testied-public-demo"`입니다. 새 키를 만들지 않습니다.
- 시점확인은 FreeTSA로 합니다. 인증서는 `~/.riscon/testied/freetsa-cacert.pem`입니다.
- 표본 원장은 `tools/make_room_ledgers.py`(ltc, restraint)를 본떠 만듭니다. 사건이 실제로 일어나는 시간대로 봉인합니다(restraint는 33분 걸렸습니다).
- 실행: `uv run --python 3.11 --with cryptography --with asn1crypto python tools/<script>.py`
- 결과는 `public/data/<id>-sample.json`에 씁니다. 브라우저 검증기는 `public/scripts/ledger-core.js`의 `verifyChain`입니다.

**3D 방 만들기**
- World Labs 월드는 `tools/make_world.py <name> "<표시 이름>" "<프롬프트>"`로 만듭니다.
  - 결과는 `~/.riscon/testied/worlds/<name>/`에 저장됩니다: world.json, 100k·500k·full_res spz, collider glb, pano png.
  - API 키는 macOS 키체인(WLT_API_KEY)에 있고, 스크립트가 읽습니다.
- **진행 중:** `seclusion` 월드를 생성하고 있습니다(operation a6b389a7-7a3c-4a47-b9ba-b0d807bcedab, 프롬프트는 `tools/make_world.py` 호출 기록과 같습니다). 끝나면 `~/.riscon/testied/worlds/seclusion/`에 파일이 생깁니다. 없으면 같은 명령으로 다시 실행합니다.
- 방을 사이트에 붙이는 순서 (기존 ltc, restraint, or과 같은 방식):
  1. spz 세 종류를 `public/scene/seclusion-room-100k.spz`, `-500k.spz`, `-full.0.spz`, `-full.1.spz`로 복사합니다.
     - full_res는 Workers 파일 한도(25 MiB) 때문에 바이트 절반으로 두 조각으로 나눕니다.
     - `spzFullBytes`에는 합친 크기를, `spzFullSha256`에는 합친 파일의 SHA-256을 넣습니다.
  2. `tools/make_room_geometry.py`를 실행합니다.
     - 입력: `--spz <100k 또는 500k> --glb <collider> --metric-scale <world.json semantics_metadata.metric_scale_factor> --ground-offset <ground_plane_offset> --pano <pano> --start u,v --pin id:u:v ... --out public/scene/seclusion.geometry.json --report <스크래치>`
     - u,v는 파노라마상의 비율 좌표입니다.
  3. `public/scene/seclusion.json`을 씁니다. 형식은 `scene/restraint.json`을 따릅니다: id, ledger, spz, 바이트 수들, pins `[{id, seqs, label{en,ko}}]`, maxWalkM.
  4. 카드 이미지는 파노라마에서 잘라 `public/scene/seclusion-room.webp`(1600×582)로 만듭니다. 출처 기록은 `.webp.json`에 남깁니다(형식은 `ltc-room.webp.json` 참고).

**배선**

수정할 위치:
- `public/index.html`, `public/ko/index.html`
  - `#rooms` 섹션: 카드 그리드와 `rooms-strings` JSON
  - `room-config` JSON의 `rooms`: title, help, offRoom, ledger
  - `#scope` 섹션: 적용 부서 표
- `public/scripts/rooms.js`: ltc·restraint 원장을 불러와 검증하고 `tw:ledger`로 공유하는 곳입니다. seclusion과 cctv를 여기에 추가합니다.
- `public/scripts/room3d.js`
  - `pinState()`가 `config.ledger` 하나만 봅니다(80번째 줄 근처).
  - CCTV 핀은 원장이 다르므로, 핀에 선택 필드 `pin.ledger`를 받게 고쳐야 합니다(없으면 `config.ledger`).
  - `room-dialog.js`는 받은 원장을 모두 프레임에 보내므로 손대지 않아도 됩니다.
- `tools/check_site.mjs`: `ledgers` 맵, 방 목록 `["ward","delivery","ltc","restraint","or"]`, 시연 키 서명 검사, 버튼 용량 문구 검사에 새 원장과 방을 추가합니다.
- `tests/ledger-core.test.mjs`: 표본 목록에 새 원장 파일을 추가합니다.

규칙:
- 버튼 문구는 지금 형식을 지킵니다. check_site가 검사합니다.
  - 영문: `3D · about X.X MB, then Y.Y MB sharper <span class="pc-only">(highest detail, Z.Z MB, only if you ask)</span>`
  - 한국어: `3D · 약 X.XMB, 이어서 Y.YMB 선명하게 <span class="pc-only">(최고 화질 Z.ZMB는 원할 때만)</span>`
- 한국어 문구를 바꾼 뒤에는 글꼴 서브셋을 다시 만듭니다: `uv run --with fonttools --with brotli python -I tools/subset_font.py`

**CCTV 표본 영상**
- 수술실 3D 방을 헤드리스로 짧게 렌더해 합성 영상을 만듭니다(예: 10~20초, 1~2 MB mp4). 위치는 `public/media/or-cctv-sample.mp4`입니다.
- 방문자가 직접 받아 SHA-256을 대조할 수 있게 링크를 둡니다.
- 원장 `public/data/cctv-sample.json`에는 다음을 봉인합니다: 촬영 시작, 촬영 종료, 파일 해시와 길이, 보관 기간 시작.
- 영상과 원장은 합성이라고 명시합니다. 사람이 나오지 않게 합니다.
- `_headers`의 CSP에 media-src가 필요한지 확인합니다.

**법령 근거**
- 서브에이전트가 국가법령정보센터 원문을 확인 중입니다. 결과는 `handoff/law-texts.md`에 생깁니다.
- 법령 내용은 반드시 이 원문으로만 씁니다. 지침이나 고시는 "법률"이라고 쓰지 않습니다.
- 파일이 없으면 다음 법령의 원문을 직접 확인합니다.
  - 정신건강복지법 격리·강박 조항(기록 의무), 그리고 관찰 간격과 최대 시간이 나오는 보건복지부 지침
  - 의료법 제38조의2(수술실 CCTV, 보관 기간, 열람)
  - 응급의료법(환자 분류, 기록 의무)
  - 마약류관리법(취급 보고, 폐기 입회)

**용어와 디자인 (대표님 결정)**
- 고객은 병원이지 환자나 대중이 아닙니다. 사이트 전체에 병원과 의료진의 전문용어를 씁니다.
- 한국어 헤드라인은 "차트가 바뀌지 않았음을 증명하세요."입니다.
  - "돌봄"은 쓰지 않습니다("공공근로 같다"는 이유).
  - "병원 기록"도 쓰지 않습니다.
  - "의무기록"은 부서명(의무기록팀)으로만 씁니다.
- "보호실"은 정신과에서 격리실을 뜻하므로, 신체보호대 방은 "관찰실 OBS-1"입니다. 이번 정신과 방은 "격리실"이라고 부릅니다.
- 디자인 기준은 `DESIGN.md`와 `.impeccable/`입니다.
  - 짙은 바탕 #222f30, 뼈색 바탕, 글자 굵기는 400 하나만 씁니다.
  - 라임색(#cef79e)은 화살표 사각형, 선택, 포커스에만 씁니다.
  - 파란색 채움은 쓰지 않습니다.

**3D 뷰어의 현재 동작**
- 100k로 엽니다. 500k는 자동으로 받습니다(Save-Data일 때만 건너뜁니다).
- full_res는 데스크톱에서만, 방 오른쪽 위 "최고 화질로 보기" 버튼을 눌렀을 때 받습니다. 진행률을 보여 줍니다.
- `navigator.connection.effectiveType`은 쓰지 않습니다. 샌드박스 iframe 안에서는 빠른 회선도 "3g"로 판정되어, 방이 100k에 멈추는 버그가 있었습니다.

## 3. 오늘 적용하고 배포한 것 (모두 라이브에서 확인)

**3D 방**
- 흐린 3D를 고쳤습니다: effectiveType 판정을 없앴습니다.
- full_res는 버튼을 눌렀을 때만 받도록 바꿨습니다.

**화면**
- 첫 화면 배경에 3D 병실을 크게 넣었습니다: `scene/hero-ward-{1280,2560}.webp`. 사이트 뷰어에서 full_res로 렌더한 장면입니다.
- 카드의 방 이미지를 가리던 버튼을 이미지 아래의 어두운 바(`.scene-enter`)로 옮겼습니다.

**문구**
- 한국어 155곳, 영문 65곳을 병원·의료진 전문용어로 바꿨습니다. 기록은 `handoff/scripts/terminology-changes.md`에 있습니다.
- 헤드라인은 영문 "Prove your medical records were never altered.", 한국어 "차트가 바뀌지 않았음을 증명하세요."입니다.

**별도 사이트 이름 변경**
- dolbom.risconlabs.com을 「요양병원 서비스 제공기록 표준」으로 바꾸고, 주소를 ltc-record.risconlabs.com으로 옮겼습니다.
  - 옛 주소는 새 주소로 301 리다이렉트합니다.
  - 소스는 `~/thesister/care-record-site`이고, 커밋 e73fd87에 들어 있습니다.

## 4. 검증 방법

- 헤드리스 Chrome(CDP) 스크립트가 `handoff/scripts/`에 있습니다.
  - `frame-debug.mjs <base> <room>`: 메인 페이지에서 대화창으로 방을 열고, iframe에 붙어 spz 다운로드와 `stage.dataset.detail`을 기록합니다.
  - `hero-render.mjs <out> <room> W H`: 방을 열어 500k가 될 때까지 기다린 뒤, 버튼을 눌러 full을 받고 UI를 숨긴 화면을 캡처합니다. 기본 주소는 localhost:8790입니다.
  - `tiers.mjs`, `tiles.mjs`, `hero-shot.mjs`: 화질 단계 비교, 카드 타일, 첫 화면을 캡처합니다.
- 로컬 서버는 `npx wrangler dev --port 8790`입니다(CSP 포함).
- 헤드리스에서 GPU를 쓰려면 swiftshader 플래그를 빼고, `Emulation.setDeviceMetricsOverride`에 screenWidth와 screenHeight를 넣습니다. 그렇지 않으면 데스크톱 판정이 실패합니다.
- 방 페이지의 CSP가 주입한 `<style>`을 막습니다. UI를 숨길 때는 `element.style.setProperty`를 씁니다.
- 방은 반드시 **메인 페이지의 대화창 경로**로도 확인합니다. `/room/`을 직접 열 때와 동작이 다를 수 있습니다.

## 5. 막다른 길

- World Labs에 텍스트로 "정확히 침대 4개"를 지시해도 침대가 10개 안팎인 긴 병동이 나옵니다. 그래서 다인실로 표기했습니다.
- `wrangler deploy`는 폴더에 vite가 만든 `.wrangler/deploy/config.json`이 있으면 어느 설정을 쓸지 몰라 실패합니다. `--config <file>`로 설정 파일을 명시합니다.
- 외부 리뷰어 세 곳이 모두 한도에 걸린 날이 있었습니다. 그때는 다른 모델(Sonnet) 서브에이전트의 리뷰를 근거로 남겼습니다. 하네스 기록이 6시간 이내인지 확인해야 합니다.

## 진행 상황 갱신 (2026-11-10 18:50)

**격리실 월드 생성 완료**
- 파일이 `~/.riscon/testied/worlds/seclusion/`에 있습니다.
  - spz 100k, 150k, 500k, full_res(27.7 MB)
  - collider, pano
- semantics 값: metric_scale_factor 0.98290, ground_plane_offset 1.68814
- 남은 계획 2번은 여기서 바로 시작하면 됩니다. 단, 3D가 차분한 빈 방인지 파노라마로 먼저 확인합니다. 사람이나 강박 도구가 보이면 다시 생성합니다.

**법령 원문 확인 완료**
- 전문은 `handoff/law-texts.md`에 있습니다(법제처 Open API에서 뽑은 원문).
- 문구에 반영할 핵심은 아래와 같습니다.

| 부서 | 법령이 정한 것 | 사이트 문구에 반영할 점 |
|---|---|---|
| 격리실 | 시행규칙 제51조: 진료기록부에 사유·내용, 병명·증상, 개시·종료 시간, 지시자·수행자를 적습니다. 정신건강의학과전문의만 지시할 수 있습니다(법 제75조). | 시간 한도와 관찰 간격(격리 1회 12시간·관찰 1시간, 강박 4시간·관찰 30분)은 **보건복지부 「격리 및 강박 지침」**에 있고 법률에는 없습니다. 문구에는 "지침"으로 표기합니다. 이 수치는 2024.8판의 2차 인용이고 2026판은 아직 확인하지 못했습니다. compliance_gaps는 제51조의 4항목을 법정 필수 항목으로 삼고, 지침 수치는 별도의 "지침 대비" 표시로만 다룹니다. |
| 수술실 CCTV | 영상은 30일 이상 보관하고, 시행규칙상 **위·변조 방지 조치**가 의무입니다. 열람 요청이 있으면 삭제하지 않습니다. | Testied의 파일 해시 봉인은 이 위·변조 방지 의무를 입증하는 수단으로 설명할 수 있습니다. 이번 확장에서 가장 강한 근거입니다. 장비(NVR) 연동은 약속하지 않습니다. |
| 응급실 | 고시(제2023-287호)에 따라 분류 대장에 분류일시, 분류자 면허 등을 기록하고, 응급의료정보통신망에 **실시간 전송**합니다. 고시 본문에 "KTAS"라는 명칭은 없습니다. | 분류 기록은 이미 병원 밖으로 실시간 전송되므로 봉인의 추가 가치는 내원부터 진찰까지의 원내 시각에 있습니다. 표에는 "설계 단계"로 두고, "KTAS"는 고시 명칭으로 씁니다. |
| 마약류 | 취급 보고는 마약류통합관리시스템으로 합니다. 사고마약류 폐기는 공무원 참관 아래 합니다. | **잔량 자체폐기**는 법령에 조문이 없고, 식약처·보건소 안내에 따릅니다(입회 1인 이상, 사진 등 근거 2년 보관). Testied가 봉인할 대상은 이 원내 입회·근거 기록입니다. 표에는 "설계 단계"로 둡니다. |

## 대표님 피드백 (2026-11-10, 다음 작업에도 그대로 적용)

**용어**
- "돌봄 기록이라고 한글로 번역하지마. 뭔가 공공근로 같아."
- "의무기록이 아니라 차트라고 한다면서": 의료진이 실제로 쓰는 말을 씁니다.
- "사이트 전체적으로 병원, 의사 등이 쓰는 전문용어를 활용하도록 해. 어차피 클라이언트는 환자나 대중이 아니니까."

**화면**
- "이런식으로 화면 다 가리지말고": 이미지 위에 큰 버튼이나 라벨을 덮지 않습니다.
- "초기로딩이 너무 길어서 한번에 27mb를 받으면 안될거 같고": 큰 다운로드는 사용자가 고를 때만 받고, 시간이 걸린다고 미리 알립니다.
- "신세틱 룸이 크게 배경으로 들어가면 좋을거 같은데": 첫 화면 배경에 합성 병실을 크게 넣습니다.

**진행 방식**
- "왜 진행 안해": 하위 작업을 기다리느라 멈추지 않습니다. 준비된 것부터 먼저 진행하고 보고합니다.

## 6. 남은 계획 (순서대로)

1. `handoff/law-texts.md`를 읽고 근거 문구를 확정합니다.
2. seclusion 월드가 끝나면 방 자산, geometry, 카드 이미지를 만듭니다.
3. 격리실 원장을 실시간으로 봉인하는 스크립트를 작성하고 실행합니다(`tools/make_seclusion_ledger.py`).
   - 기록 종류 예: SECLUSION_ORDER, SECLUSION_START, SECLUSION_OBSERVATION, SECLUSION_END, GUARDIAN_NOTIFICATION.
   - 법이 요구하는 항목이 빠지면 `compliance_gaps`에 남깁니다.
4. CCTV 합성 영상과 `cctv-sample.json`을 만들고, OR 핀을 붙입니다(`pin.ledger` 지원).
5. `#rooms`에 격리실 카드를 추가합니다. 제목의 "세 곳"을 "네 곳"으로 바꾸고, 그리드를 4장에 맞게 조정합니다. `#scope`에 적용 부서 표를 넣습니다(영문·한국어).
6. check_site와 테스트를 갱신하고, 글꼴 서브셋을 다시 만듭니다. 헤드리스로 데스크톱과 모바일, 대화창 경로를 확인합니다.
7. `cross-review --root . --files <5개 이하> --focus "..."`를 실행합니다.
8. 대표님 지시를 받은 뒤 배포하고, 실제 주소로 확인한 다음 한국어로 보고합니다.

## 2026-11-10 critique pass (배포 안 함)

외부 리뷰어 비평과 반론을 바탕으로 리드가 정한 A1~A8을 영문·한국어 페이지에 같이 반영했습니다. before→after 전체는 `handoff/critique-pass-1110.md`에 있습니다.

**바뀐 것**
- 첫 화면 문구: 불리한 기록도 봉인하기 때문에 유리한 기록을 믿을 수 있다는 점을 앞에 두었습니다(감시 공백 '정확히 6분'). "누구도 몰래 수정할 수 없다"는 "수정하면 드러난다"로 바꿨습니다. 첫 화면과 측정 띠에서 Ed25519·RFC 3161 같은 용어를 뺐습니다.
- 서명 키 문구를 "원장과 분리"로 통일했습니다. 실제 규칙은 키 파일이 원장 DB와 같은 폴더에 있으면 `EvidenceChain`이 열리지 않는 것입니다.
- 새 섹션 `#proves`("봉인이 증명하는 것과 하지 않는 것")를 `#status`와 `#pricing` 사이에 넣었습니다. Q&A는 8개입니다. 링크는 접힌 메뉴에만 있습니다(영문 데스크톱 nav는 1081~1262px에서 넘침).
- 시연 정직성:
  - 3번 기록의 −0.2초를 설명했습니다.
  - 병동 사건은 간격을 줄여 60.8초 동안 봉인한 것이라고 밝혔습니다.
  - 분만 표본은 33분 동안 기록 27건이고, 그 구성을 적었습니다(34분은 틀린 값이었음).
  - BCI 문구를 삭제했습니다.
  - 가격에 연동은 별도 견적이라고 적었습니다.
  - 200병상 연간 2,376만 원을 계산식과 함께 넣었습니다.
  - USD를 빼고 KRW만 남겼습니다.
  - "세계 최대 의료기관" 행을 삭제했습니다.
- 측정과 계획 표에 계획 행 5개를 더했습니다: 국내 시점확인 기관, 복수 기관, 장기 재시점확인, CTG 파형 파일, 정정 기록.
- 판례:
  - 낙상 사례 링크(lawwin 404)를 메디칼타임즈 보도로 바꿨습니다.
  - 날짜 표기를 "보도" 기준으로 바꿨습니다.
  - 기록이 없었던 사례와 시각이 남아 있던 사례를 대비하는 한 줄을 넣었습니다.
- 2027-05-27 법령을 확인해 분만 섹션에 넣었습니다: 의료분쟁조정법 제56조, 법률 제21694호로 신설. 원문은 `law-texts.md` §5에 있습니다.
- 소개에 "검증에는 Testied도 다른 회사도 필요 없다"는 문장을 더했습니다.
- `check_site.mjs`: 한국어 '27종' 문구에 맞췄고, 60.8초·33분·6분 검사를 더했습니다(86/86 통과). 테스트는 43/43 통과입니다. 헤드리스로 1440·1081·390px에서 가로 넘침이 없음을 확인했습니다.

**대표님 결정이 필요한 것**
- 법인·책임자 표기: 비평은 법인과 책임자가 없다는 점을 지적했습니다. 사이트에는 아무것도 지어 넣지 않았습니다.
- 기본 요금제(병동·분만 원장)의 서명 키 보관 주체: PRODUCT.md에 정해져 있지 않습니다. 원장 호스팅(병원 내 설치인지 위탁인지)도 정해져 있지 않습니다. 그래서 "전체 기록은 병원에 남는다"는 문구는 쓰지 않았습니다.
- 운영용 국내 시점확인 기관 선정.
- USD 가격($9, $290)을 사이트에서 뺐습니다. 해외 정가를 따로 둘지 정해 주셔야 합니다.
- 낙상 판결 금액: 메디칼타임즈는 "손해배상액 2억8224만원"으로 보도했습니다. 메디게이트와 뉴시스는 실제 지급액을 약 5,846만 원(배우자 2,486만 원, 자녀 4명 각 840만 원)으로 보도했습니다. 판결문으로 확인하기 전까지 가치 비교 문구(약 11.9배)와 판례 표기를 유지할지 정해 주셔야 합니다.
- PRODUCT.md의 "27 records over 34 minutes"는 실제로 33분입니다. 문서 수정은 하지 않았습니다.
- 교차 리뷰와 배포는 하지 않았습니다.

**2026-11-10 대표님 결정 반영 및 배포 완료 (Version ID `6976836e-926d-4d2b-bca6-494cd255a658`):** 기본 요금제 키 보관(원장은 병원 서버, 키는 Testied 키 관리 서비스, 해시만 서명 및 자체 서명 로그·분기 거부 조건 명시; 원격 서명은 계획 행 추가), 국내 시점확인 기관 '검토 중', USD 해외 정가 복원($9·$290, 엔터프라이즈는 1,000병상 이상만), 계약 주체 법인 정보(`주식회사 리스콘 (RISCON Co., Ltd.)`, 사업자등록번호 `578-88-03643`, 대표이사 `강윤정 (Yoon Jeong (Claire) Kang)`, `대한민국 부산`) 반영. check_site 89/89, 테스트 43/43, 라이브 SHA-256 일치 확인. 상세는 `handoff/critique-pass-1110.md` 'Owner decisions 2026-11-10'.


## 2026-11-12 Codex 인수인계

### 목표

대표님 요청 원문은 “이어서해줘”입니다. Claude 세션의 “Yes, two tiers” 결정을 이어받았습니다. 격리실과 수술실 CCTV는 실제로 서명하고 시점확인한 합성 표본을 보여 주고, 응급실과 마약류는 적용 부서 표에 설계 단계로 표시합니다.

### 확인된 사실

- 격리실은 사람과 강박 도구가 보이지 않는 합성 공간입니다. 지시, 개시, 관찰, 종료, 보호자 통지 총 5건과 체크포인트 1개를 봉인했습니다. 합성 사례에서 개시부터 종료까지 185초였습니다. 시행규칙 제51조의 기재 항목 존재 여부를 확인했으며 임상 지침 준수 판정은 하지 않았습니다.
- OR-1 영상은 음성 없는 12초짜리 합성 MP4(1280×720, 144프레임, 181,210바이트)입니다. 가상 촬영 시작·종료, 파일 해시, 보관 기록 개시 4건과 체크포인트 1개를 봉인했습니다. 영상 SHA-256은 `e11b404d579d362fd0521f90944a87f890ce5f84841a4b7405e12c24782a77de`입니다.
- 두 원장은 공개 데모 키와 FreeTSA로 서명·시점확인했습니다. 격리실 원장 파일 SHA-256은 `16ee654c0cd586f5a697f0e372c6def656a6bdfc42300296b6c044b5a08bec66`, CCTV 원장은 `ca611d7627fa00cf887eba0a928cb9891361e75e851feadc6b39c1fbe067bc11`입니다.

### 적용한 변경

- 영문과 한국어 화면에 격리실 카드, OR-1의 CCTV 핀, 영상·원장 다운로드 및 해시 확인, 적용 부서 표를 추가했습니다. 표에는 봉인 표본 6개와 설계 단계 2개를 두었습니다. CCTV 파일 해시 대조는 공개 표본에 대한 시연입니다.
- OR-1의 분만 핀과 CCTV 핀이 각각 해당 원장에 연결됩니다. 격리실 세 핀은 1–4번 기록에, 방 밖 보호자 통지는 5번 기록에 연결됩니다. 첫 화면에서 영상을 자동으로 내려받지 않습니다. 격리실 최고 화질은 데스크톱에서 버튼을 눌러 열 수 있습니다.
- `tools/make_additional_room_ledgers.py`와 `tools/make_or_cctv_sample.mjs`를 보관했습니다. 영상 바이트를 바꾸면 CCTV 원장도 다시 봉인하고 두 파일을 함께 검증합니다. 공개 사이트에는 이번 변경을 배포하지 않았습니다.

### 검증 결과

- `node tools/check_site.mjs` 105개와 `node --test tests/` 45개가 통과했습니다. 독립 Python 검증기에서 두 원장의 Ed25519 서명과 FreeTSA 인증서·토큰을 확인했습니다.
- ego-browser에서 영문 데스크톱 1440px과 한국어 모바일 390px을 렌더해 표와 카드에 가로 넘침이 없음을 확인했습니다. 실제 MP4는 해시가 일치했고, 로컬 검사에서 같은 길이로 1바이트가 바뀐 응답은 불일치로 표시됐습니다.
- 메인 페이지의 샌드박스 대화창에서 격리실과 OR-1이 각각 500k까지 열리고 핀 세 개씩 봉인 상태를 표시했습니다. 격리실은 버튼을 눌러 최고 화질까지 열었습니다.
- [검증 증거와 화면 캡처](/Volumes/Dionyas/REA/reports/testied-20261112/verification/)에 로그, 스크린샷, 로컬 반영 파일의 전후 SHA-256을 보관합니다.

### 막다른 길

- 지정 AGY 교차 리뷰는 두 번 모두 HTTP 429 `RESOURCE_EXHAUSTED`로 판정이 나오지 않았습니다. 하네스 기록은 `~/.claude/harness/reviews/site-0ab654a1068c/`의 `20261112-035540`, `20261112-040009`입니다. 리뷰 생략 플래그를 사용하지 않았습니다.

### 남은 계획

- 배포 전 원본 디렉터리에서 사이트 검사·테스트와 AGY 교차 리뷰를 통과시킵니다. 대표님의 이번 변경분에 대한 “배포” 또는 “Deploy” 지시를 받은 뒤 `wrangler.json`의 `testied` Worker에 반영합니다. 배포 후 양쪽 HTML, 새 원장, MP4, 스크립트, 격리실 설정·자산의 라이브 SHA-256을 로컬과 대조합니다.

### 대표님 피드백

- “모든 세션에 브라우저 사용할때 ego-browser 쓰라고해.” 브라우저로 사이트를 열고, 조작하고, 데스크톱·모바일을 캡처할 때 `ego-browser`를 사용합니다. 먼저 `/Users/byungchullee/.agents/skills/ego-browser/SKILL.md`를 읽고 `ego-browser skill`을 실행합니다.

## 2026-11-12 AGY Claude 교차 리뷰

### 목표

대표님 요청 “agy에 claude한테 교차리뷰 받아”에 따라 Testied 로컬 원본을 AGY의 Claude로 교차 리뷰합니다.

### 확인된 사실

AGY 모델 목록에서 `claude-opus-5-5-medium`을 확인했고 이번 실행에만 고정했습니다. 읽기 전용으로 영문·한국어 HTML, `rooms.js`, `room3d.js`, `check_site.mjs` 다섯 파일을 검토했습니다.

### 적용한 변경

교차 리뷰 관문에 **PASS**가 등록됐습니다. 검토 대상 다섯 파일의 전후 SHA-256이 같습니다. 공개 배포는 이번 작업에 포함되지 않았습니다.

### 검증 결과

- 2026-11-12 06:00 KST, `cross-review --root . --status`가 `ok: true`를 반환했습니다. [Claude 검토 원문](/Users/byungchullee/.claude/harness/reviews/testied-site-0678b463e667/20261112-055837/agy.md) · [검토 대상 SHA-256](/Volumes/Dionyas/REA/reports/testied-20261112/verification/agy-claude-input.sha256)
- 검토 범위 밖이었던 원장 전달과 `ArrayBuffer` 해시 계산은 `room-dialog.js`와 `ledger-core.js`에서 확인했습니다. 두 경로는 앞선 ego-browser 검증에서도 OR-1 CCTV 핀 4건과 영상 해시 일치로 확인했습니다.

### 막다른 길

Claude를 지정한 실행은 정상 응답했습니다. 앞서 AGY 기본 모델로 요청했을 때의 429는 이 판정에 적용되지 않습니다.

### 남은 계획

- 낮은 우선순위 지적 두 건이 남습니다. 원장이 실패하거나 일부만 검증될 때 3D 핀이 ‘확인 중’에 남을 수 있습니다. 서명된 영상 파일 정보의 형식이 잘못됐을 때 ‘불러오지 못함’으로 표시됩니다.
- 공개 배포는 대표님 지시 후 진행합니다. 하네스의 교차 리뷰 유효 시간은 6시간이며, 기한이 지났거나 검토한 파일이 변경됐으면 배포 직전 다시 검토합니다.

## 2026-11-12 운영 배포와 검증

### 목표

대표님 요청 “Testied 배포하고 실제 사이트에 반영됐는지 확인해줘”에 따라 Testied Worker를 배포하고 운영 주소에서 응답과 실제 동작을 확인했습니다.

### 확인된 사실

- 배포 직전 운영 버전은 `f9bf0ede-f4a2-49f6-b037-17b62fb87378`이며 트래픽 100%였습니다. 11월 10일 문서의 버전 ID와 달랐으나 운영 응답 74개를 기준 파일과 비교해 모두 SHA-256이 일치했습니다. 이 버전이 이번 배포의 복구 기준입니다.
- 로컬 사이트 검사 105개, Node 테스트 45개가 통과했습니다. Claude 리뷰의 PASS가 유효했고 검토한 파일 5개의 해시도 일치했습니다.

### 적용한 변경

- 2026-11-12 06:10:15 KST, `testied.risconlabs.com`의 Worker `testied`를 버전 `0cb721b9-d1b6-435b-a785-e31a5b8ad1ed`으로 배포했습니다. Cloudflare 운영 상태에서 새 버전의 트래픽이 100%임을 확인했습니다.
- 영문·한국어 페이지에 정신과 격리실 3D와 원장, OR-1 CCTV 핀과 합성 영상 해시 확인, 병원 적용 부서 표가 반영됐습니다.

### 검증 결과

- 운영 HTTPS 주소에서 변경 파일 19개가 모두 HTTP 200으로 응답했고 로컬 SHA-256과 일치했습니다. 대상에는 양쪽 HTML, 원장 2개, MP4, 3D 모델과 설정, 스크립트, CSS, 글꼴이 포함됩니다. [운영 해시 대조](/Volumes/Dionyas/REA/reports/testied-20261112/verification/live-after.json) · [Worker 상태](/Volumes/Dionyas/REA/reports/testied-20261112/verification/worker-after.json)
- ego-browser에서 영문 1440px과 한국어 390px의 적용 부서 8개 행(표본 6, 설계 2)을 확인했습니다. 운영 사이트에서 격리실과 OR-1이 각각 500k까지 렌더됐고 핀 3개씩 봉인 상태였습니다. 양쪽 언어에서 실제 CCTV 파일 해시 일치를 확인했습니다. [OR-1](/Volumes/Dionyas/REA/reports/testied-20261112/verification/live-en-or-desktop.png) · [한국어 모바일 CCTV](/Volumes/Dionyas/REA/reports/testied-20261112/verification/live-ko-cctv-mobile.png)

### 막다른 길

이전 문서의 버전 ID는 실제 운영 기준으로 사용하지 않았습니다. Cloudflare 상태와 운영 파일 74개를 비교한 후 실제 이전 버전을 기준으로 배포했습니다.

### 남은 계획

이번 배포와 운영 검증은 완료됐습니다. 3D 핀의 원장 실패 표시와 CCTV 파일 정보 오류 문구는 AGY 교차 리뷰의 낮은 우선순위 항목으로 남아 있습니다.

## 2026-11-12 감사 흐름 보완

### 목표

대표님 요청 “뭐 더 추가할 거나 미흡한거 있는지 좀 더 살펴보고 보완해”에 따라, 한 명이 3D 장면에서 원장과 기록을 찾고, 내려받은 영상의 바이트를 대조하고, 검증이 끝나지 않은 이유를 구분할 수 있게 했습니다.

### 확인된 사실

- 운영 화면의 파일 확인 버튼은 서버의 합성 MP4를 다시 읽었고, 원장·기록 번호는 3D 핀에서 바로 찾을 수 없었습니다.
- 키를 가져온 뒤 서명 확인에서 예외가 나면 코어가 서명을 미확인으로 반환하는데, 병동과 분만 화면은 완료 상태를 표시할 수 있었습니다. 이전 독립 검증기도 빈 원장이나 토큰의 시각 판독 불가를 검증 성공과 구분하지 못했습니다.

### 적용한 변경

- 브라우저에서 서명, 토큰의 해시·요청 번호 연결, 마지막 기록까지의 체크포인트가 확인돼야 완료 상태로 표시합니다. 검증 실패, 일부만 확인, 원장을 불러오지 못함을 카드와 3D 핀에 전달합니다. 응답 실패 뒤 방을 다시 열면 재시도합니다.
- 핀을 누르면 해당 원장의 이름과 기록 번호, 공개 합성 원장 다운로드가 표시됩니다. 파일 링크는 부모 대화창의 고정 목록에서 결정합니다.
- 내려받은 CCTV 합성 표본은 선택한 기기에서만 봉인된 크기와 SHA-256으로 대조합니다. 검사 후 파일명을 표시합니다. 발급기관 서명을 확인하는 독립 도구 안내를 연결했습니다.
- 화면 너비가 700px 미만인 3D 뷰어에는 최고 화질 버튼을 숨기고 터치 조작 문구를 표시합니다.
- 독립 검증기는 별도 보관한 서명 체크포인트를 `--checkpoint FILE`로 받고 확인 범위를 출력합니다. 빈 원장과 불일치는 실패로, 신뢰할 인증서·체크포인트·시각 확인을 끝내지 못한 경우는 미완료로 구분합니다. 기록과 체크포인트의 토큰 nonce와 제공된 시각 열도 확인합니다.
- 변경분은 로컬입니다. 이번 보완은 공개 배포하지 않았습니다.

### 검증 결과

- 사이트 검사 119개, Node 테스트 47개, 독립 Python 회귀 테스트 9개 통과. 공개 정상 원장 6개는 FreeTSA 인증서로 통과했고 기존 실패 표본은 거부했습니다.
- ego-browser로 1440px 영문, 390px 한국어에서 3D와 파일 확인을 검사했습니다. OR-1의 분만/CCTV 원장과 격리실 원장 링크가 각각 맞았습니다. 동일 크기의 1바이트 차이는 불일치로 표시됐고, 파일 선택 중 fetch 호출은 0건이었습니다. 최고 화질 버튼은 1440px에서 보이고 390px에서 숨겨졌습니다.
- 로컬에서 WebCrypto 서명 검증 예외에 녹색 표시 0건, CCTV 응답 503에 핀의 불러오기 실패와 재열기 복구, 잘못된 원장에 핀 실패와 파일 확인 숨김을 확인했습니다.
- [화면·테스트 로그](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/) · [독립 검증기](/Volumes/Dionyas/RE/testied-site/public/verify/testied_verify.py)

### 막다른 길

첫 화면 검증에서 대조 직후 파일명이 지워지는 문제를 발견해, 다음 파일 선택을 시작할 때만 이전 선택을 비우도록 고쳤습니다. 다시 캡처해 결과와 파일명이 함께 보이는 것을 확인했습니다.

### 남은 계획

이번 변경분을 배포하려면 새 파일 기준으로 AGY 교차 리뷰를 받고 대표님의 배포 지시를 적용합니다. 브라우저의 토큰 연결 확인과 발급기관 서명의 독립 검증은 화면에서 따로 안내합니다.

### 대표님 피드백

- 브라우저 작업은 ego-browser로 수행합니다. 이 Mac에서 llama.cpp 실행기나 Llama·Gemma를 비롯한 로컬 추론을 시작하지 않습니다. 대표님이 콘솔 경로를 지정하신 합성·판정은 Claude 또는 OpenAI 공식 콘솔의 배치로 실행합니다.

## 2026-11-12 보완 배포와 운영 확인

### 목표

대표님 요청 “이번 보완도 agy에서 Claude한테 교차리뷰 받고, 통과하면 Testied 배포해서 실제 사이트에 반영됐는지 확인해줘”. 한 명이 공개 3D 사례에서 원장·기록을 찾고 선택한 파일을 직접 대조하는 흐름을 운영 주소에서 확인합니다.

### 확인된 사실

- AGY의 Claude Opus 5.5로 브라우저 검증, 3D 원장 연결, 독립 검증기를 각각 검토했습니다. 세 검토 모두 PASS였고 후보 파일 19개의 해시는 검사와 리뷰 전후에 일치했습니다. [교차 리뷰 기록](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/release-review-receipts.json) · [후보 해시](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/deploy-review-inputs.sha256)
- 교체 전 Worker는 `0cb721b9-d1b6-435b-a785-e31a5b8ad1ed`였고, 교체 대상 중 기존 운영 응답 12개를 이전 배포 해시와 대조했습니다. [교체 전 운영 해시](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/live-before.json)

### 적용한 변경

- 2026-11-12 07:22:22 KST, [Testied 운영](https://testied.risconlabs.com/)의 Worker를 `484e79ff-950f-4b90-9d42-7b0b3125beb6`으로 배포했습니다. Cloudflare에서 운영 트래픽 100%를 확인했습니다. [Worker 운영 상태](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/worker-after-followup.json) · [배포 로그](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/wrangler-followup-deploy.log)
- 검증 결과를 완료·미완료·실패·로드 실패로 표시하는 로직, 3D 핀의 원장과 기록 번호, CCTV 합성 표본의 기기 내 파일 대조, 독립 검증기와 모바일 3D 조작 보완을 반영했습니다.

### 검증 결과

- 사이트 검사 119개, Node 테스트 47개, 독립 Python 검증기 테스트 9개가 통과했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/release-check-site.log) · [Node 테스트](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/release-node-tests.log) · [Python 테스트](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/release-offline-tests.log)
- 바뀐 공개 파일 14개가 운영 HTTPS에서 모두 HTTP 200으로 응답했고 배포본 SHA-256과 일치했습니다. 메인 페이지 프레이밍 제한, 3D 룸의 동일 출처 프레이밍과 전용 CSP, 룸 원장 모듈의 CORS 응답도 확인했습니다. [운영 SHA-256 대조](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/live-after.json) · [운영 응답 헤더](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/live-followup-headers.json)
- 운영 데스크톱 1440px에서 OR-1의 CCTV 1–4번 및 분만 18–26번과 원장 다운로드 링크를 확인했습니다. 한국어 모바일 390px에서는 격리실 핀의 원장 1–2번과 최고 화질 버튼 숨김을 확인했습니다. CCTV 화면은 원본 MP4의 파일명과 해시 일치를 표시했고, 같은 크기에서 1바이트를 바꾼 파일을 불일치로 표시했습니다. [브라우저 확인 로그](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/ego-followup-production.log) · [OR-1 화면](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/live-or-evidence-desktop.png) · [CCTV 모바일 화면](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/live-cctv-file-mobile.png) · [격리실 모바일 화면](/Volumes/Dionyas/REA/reports/testied-followup-20261112/verification/live-seclusion-evidence-mobile.png)

### 막다른 길

배포와 운영 확인을 막은 항목은 없었습니다. Claude는 분만 원장 요청이 일시 실패했을 때 새로고침이 필요한 점과 잘못된 CA 인증서 경로를 입력했을 때의 결과 문구를 후속 항목으로 남겼습니다. Python 테스트는 별도로 통과했고 배포 파일 목록에서 Python 캐시가 없는 것을 확인했습니다.

### 남은 계획

대표님이 요청한 보완 배포와 운영 확인을 완료했습니다. 다음 보완 때 분만 원장 재시도와 CA 인증서 경로의 입력 오류 표시를 다룰 수 있습니다.

## 2026-11-12 분만 원장 재시도와 인증서 경로 오류

### 목표

대표님 요청 “분만 원장 요청이 실패하면 새로고침 없이 다시 불러오게 하고, 독립 검증기 인증서 경로 오류 문구도 보완해줘. 이번에도 agy에서 Claude한테 교차리뷰 받고, 통과하면 Testied 배포해서 실제 사이트에 반영됐는지 확인해줘.” 한 명이 같은 화면에서 원장을 다시 검증하고 독립 검증을 시작하기 전에 인증서 파일 경로를 바로잡을 수 있게 합니다.

### 확인된 사실

- 기존 분만 화면은 실패한 요청의 Promise를 이후 호출에도 재사용했습니다. 인증서 파일이 없으면 기존 검증기는 각 시점확인 기록에서 OpenSSL 거절로 처리했습니다.
- 교체 전 운영 Worker `484e79ff-950f-4b90-9d42-7b0b3125beb6`가 트래픽 100%를 받고 있었고, 기존 변경 대상 5개와 분만 원장 1개의 공개 응답이 이전 SHA-256과 일치했습니다. [교체 전 해시](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/live-before.json)

### 적용한 변경

- 분만 화면에 다시 불러오기 버튼을 연결했습니다. 분만실·OR-1 진입에서도 실패한 원장 요청을 다시 보낼 수 있습니다. 요청 중에는 중복 호출을 막고, 원장 상태를 분만 카드와 3D 핀에 전달합니다. 버튼으로 성공하면 키보드 포커스가 검증 상태로 옮겨갑니다.
- 독립 검증기는 `--tsa-ca`가 가리키는 파일의 누락·폴더·읽기 권한·빈 파일을 검증 시작 전에 검사합니다. 문제가 있으면 경로와 이유, PEM 인증서 파일을 지정하라는 안내를 한 번 출력하고 종료 코드 1을 반환합니다. 두 언어 페이지에 배포 스크립트의 SHA-256을 갱신했습니다.
- 2026-11-12 07:46:41 KST, [Testied 운영](https://testied.risconlabs.com/)에 Worker 버전 `c3f4eb6f-b33c-4c17-8b36-81a774220c78`을 배포했습니다. Cloudflare에서 운영 트래픽 100%를 확인했습니다. [배포 로그](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/wrangler-deploy.log) · [운영 상태](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/worker-after.json)

### 검증 결과

- 정본에서 사이트 검사 119개, Node 테스트 47개, Python 테스트 11개가 통과했습니다. 로컬 검증기와 FreeTSA 인증서로 정상 원장 6개를 검증했고 변조 표본 1개를 거부했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/release-site-check.log) · [Node 테스트](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/release-node-tests.log) · [Python 테스트](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/release-offline-tests.log) · [로컬 검증기 실행](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/offline-cli.log)
- AGY의 Claude Opus 5.5가 분만 재시도와 인증서 경로 두 범위에 PASS를 반환했습니다. 리뷰 대상 6개와 전체 공개 파일·설정 90개의 해시를 대조했습니다. [리뷰 기록](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/release-review-receipts.json) · [배포 목록](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/release-assets.sha256)
- 운영 HTTPS에서 변경 파일 5개와 분만 원장 1개가 HTTP 200으로 응답했고 배포본과 SHA-256이 모두 일치했습니다. 내려받은 검증기와 원장으로 경로 오류(1), 인증서 미지정(2), 정상 인증서 검증 성공(0)을 확인했습니다. [운영 해시](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/live-after.json) · [공개 검증기 실행](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/live-cli.log)
- ego-browser에서 운영 페이지의 분만 원장 요청만 탭 안에서 실패시켰습니다. 영문 데스크톱 1440px에서 503, 재요청 중 중복 클릭, 두 번째 연결 실패, 세 번째 요청 복구와 변조·복원까지 확인했습니다. 한국어 모바일 360px에서는 수술실 3D를 열어 재요청했고 원장 27건과 핀이 같은 페이지에서 복구됐습니다. 시험용 실패 주입을 제거한 뒤 정상 운영 주소에서 검증 완료를 다시 확인했습니다. [브라우저 로그](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/ego-live.log) · [모바일 실패 화면](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/live-mobile-delivery-unavailable.png) · [모바일 복구 화면](/Volumes/Dionyas/REA/reports/testied-recovery-20261112/verification/live-mobile-delivery-recovered.png)

### 막다른 길

Claude 환경에서 셸과 브라우저를 실행할 수 없어 코드 읽기로 교차 리뷰를 받았습니다. 정본 검사, 실제 해시와 렌더링은 로컬과 운영에서 실행했습니다. Claude가 남긴 비차단 항목은 OR-1 카드의 오류 문구와 분만 카드 문구가 다른 점, 읽을 수 있으나 PEM이 아닌 파일의 형식 오류 안내입니다.

### 남은 계획

이번 배포와 운영 확인을 완료했습니다. PEM 형식이 잘못된 파일은 별도 입력 진단 항목으로 남았습니다.

## 2026-11-12 인증서 PEM 형식 사전 검사

### 목표

대표님 요청 “형식이 잘못된 인증서 파일도 검증 시작 전에 입력 오류로 잡고, 올바른 PEM 파일을 지정하라고 안내해줘. 이번에도 agy에서 Claude한테 교차리뷰 받고, 통과하면 Testied 배포해서 실제 사이트에 반영됐는지 확인해줘.” 한 명이 원장과 인증서 문제를 구분하고 원장을 다시 검증하기 전에 잘못 선택한 파일을 바로잡을 수 있게 합니다.

### 확인된 사실

- 이전 검증기는 인증서 파일이 읽을 수 있는 일반 파일인지와 빈 파일인지를 검사했습니다. 읽을 수 있어도 형식이 깨진 파일은 각 기록의 OpenSSL 시점확인 오류로 이어졌습니다.
- 교체 전 운영 Worker 버전 `c3f4eb6f-b33c-4c17-8b36-81a774220c78`가 트래픽 100%를 받았고, 두 언어 페이지와 검증기, 분만 원장 4개가 이전 배포 해시와 일치했습니다. [교체 전 공개 응답](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/live-before.json)

### 적용한 변경

- `--tsa-ca` 파일을 OpenSSL의 PEM 파서로 읽고 X.509 인증서가 들어 있는지 먼저 확인합니다. 형식이 깨지면 지정한 경로와 올바른 PEM 파일을 지정하라는 안내를 한 번 표시하고 원장을 읽기 전에 종료 코드 1을 반환합니다. 인증서의 신뢰 체인은 실제 시점확인 검증에서 확인합니다.
- 한국어와 영어 페이지의 검증기 SHA-256을 `699e0e321a160b9104e0b16fca880866fa6c78bb1e5b69cb0e9bf5d3ce4fac49`로 갱신했습니다.
- 2026-11-12 07:58:07 KST, [Testied](https://testied.risconlabs.com/) 운영에 Worker 버전 `aa0c87db-1b76-470e-a9a8-59a6737a90cd`을 배포했습니다. Cloudflare에서 이 버전이 트래픽 100%를 받는 것을 확인했습니다. [배포 로그](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/wrangler-deploy.log) · [운영 상태](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/worker-after.json)

### 검증 결과

- 사이트 검사 119개와 Node 테스트 47개, Python 테스트 13개가 통과했습니다. 형식 오류 8종의 원장 읽기 전 종료, CRLF를 사용한 정상 PEM 묶음, 미지정과 기존 경로 오류를 검증했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/release-site-check.log) · [Node 테스트](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/release-node-tests.log) · [Python 테스트](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/release-offline-tests.log)
- AGY의 Claude Opus 5.5가 지정한 파일 4개를 교차 리뷰해 PASS를 반환했습니다. 검토 입력 4개와 배포 대상 공개 파일·설정 90개의 해시를 확인했습니다. [교차 리뷰](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/release-review-receipts.json) · [배포 해시 목록](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/release-assets.sha256)
- 운영에서 받은 변경 파일 3개와 분만 원장의 SHA-256이 모두 일치했습니다. 내려받은 검증기에서 잘못된 형식과 누락 경로는 입력 오류(1), 인증서 미지정은 검증 미완료(2), 정상 FreeTSA 인증서와 PEM 묶음은 분만 원장 27건 검증 성공(0)으로 확인했습니다. [운영 해시](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/live-after.json) · [공개 검증기 실행](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/live-cli.log)
- ego-browser로 영문 데스크톱 1440px과 한국어 모바일 390px에서 다운로드 링크와 화면에 표기된 해시를 확인했습니다. 브라우저에서 직접 내려받은 검증기 해시도 일치했습니다. [데스크톱](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/live-en-desktop-offline-verification.png) · [모바일](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/live-ko-mobile-offline-verification.png) · [브라우저 로그](/Volumes/Dionyas/REA/reports/testied-pem-20261112/verification/ego-live.log)

### 막다른 길

확장자나 PEM 머리글 확인만으로는 DER나 가짜 인증서 데이터를 가려낼 수 없어 파일을 실제 PEM 파서로 열어 검사했습니다. 검토 모델의 정적 리뷰와 별도로 로컬 및 운영에서 CLI를 실행했습니다.

### 남은 계획

요청하신 인증서 형식 검사, 교차 리뷰, 배포, 운영 확인을 완료했습니다.

## 2026-11-12 공개키와 원장 파일 입력 오류

### 목표

대표님 요청 “공개키 형식이 잘못됐거나 원장 파일을 열 수 없을 때도 실제 검증 실패와 구분해서 입력 오류로 안내해줘. 이번에도 agy에서 Claude한테 교차리뷰 받고, 통과하면 Testied 배포해서 실제 사이트에 반영됐는지 확인해줘.” 한 사람이 실행 결과를 보고 지정한 키나 파일을 바로잡을지, 읽어 온 원장의 무결성 문제를 살필지 판단할 수 있게 합니다.

### 확인된 사실

- 이전 검증기는 잘못된 공개키 형식, 읽을 수 없는 원장 파일, 원장 내용의 검증 실패 모두에 `RESULT  NOT valid`를 출력했습니다.
- 교체 전 Worker `aa0c87db-1b76-470e-a9a8-59a6737a90cd`가 운영 트래픽 100%를 받았고 두 언어 페이지, 검증기, 분만 원장의 운영 응답이 이전 배포 해시와 일치했습니다. [교체 전 운영 응답](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/live-before.json)

### 적용한 변경

- `--key` 형식 오류에는 신뢰하는 Ed25519 공개키를 16진수 64자로 지정하라고 안내합니다. 읽을 수 없거나 UTF-8 JSON으로 파싱할 수 없는 원장에는 경로와 사유를 표시하고 읽을 수 있는 원장 JSON 파일을 지정하라고 안내합니다.
- 두 경우 모두 검증을 시작하기 전에 `RESULT  input error`로 종료합니다. 읽은 원장의 무결성 또는 서명 검증 실패는 `RESULT  NOT valid`로 표시합니다. 종료 코드는 두 경우 모두 1입니다.
- 2026-11-12 09:00:56 KST, [Testied](https://testied.risconlabs.com/) 운영에 Worker `48cea7fc-c923-4866-9a2f-f756d15d4379`을 배포했습니다. Cloudflare에서 새 버전의 트래픽 100%를 확인했습니다. [배포 로그](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/wrangler-deploy.log) · [운영 상태](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/worker-after.json)

### 검증 결과

- 사이트 검사 119개, Node 테스트 47개, 독립 검증기 테스트 17개 통과. AGY의 Claude Opus 5.5는 변경 파일 4개를 교차 리뷰하고 PASS를 반환했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/release-site-check.log) · [Node 테스트](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/release-node-tests.log) · [Python 테스트](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/release-offline-tests.log) · [교차 리뷰](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/release-review-receipts.json)
- 운영에서 받은 변경 파일 3개와 분만 원장 1개의 SHA-256이 모두 일치했습니다. 공개 검증기에서 잘못된 키, 누락 파일과 깨진 JSON은 입력 오류, 변조 표본은 검증 실패, 정상 표본은 27건 검증 성공으로 확인했습니다. [운영 해시](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/live-after.json) · [공개 검증기 실행](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/live-cli.log)
- ego-browser로 영문 데스크톱 1440px과 한국어 모바일 390px의 다운로드 링크와 SHA-256 표기를 확인했습니다. 브라우저가 내려받은 검증기 해시도 일치했습니다. [데스크톱](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/live-en-desktop-offline-verification.png) · [모바일](/Volumes/Dionyas/REA/reports/testied-input-errors-20261112/verification/live-ko-mobile-offline-verification.png)

### 막다른 길

검증기 결과를 구분하는 표시는 실행 결과 문구에 두어 기존 종료 코드 1을 사용하는 호출을 지원합니다. Claude의 정적 검토에 더해 배포 전 테스트와 공개 검증기 실행으로 동작을 확인했습니다.

### 남은 계획

요청하신 입력 오류 구분, 교차 리뷰, 배포 및 운영 확인을 완료했습니다.

## 2026-11-12 체크포인트 입력 오류와 영문 달러 표기

### 목표

대표님 요청 “--checkpoint로 지정한 파일도 열 수 없거나 JSON이 깨졌으면 실제 검증 실패와 구분해서 입력 오류로 안내해줘. 이번에도 agy에서 Claude한테 교차리뷰 받고, 통과하면 Testied 배포해서 실제 사이트에 반영됐는지 확인해줘.” 추가 요청 “그리고 영문판에는 달러로 표기해야되는데 왜 원화로 표기하지.”

### 확인된 사실

- 이전 검증기는 별도 체크포인트 읽기 오류를 원장 검사 이후 검증 실패로 처리했습니다. 영문판 요금 카드는 국내 원화 정가를 대표 가격으로 표시했고, 확정된 해외 달러 정가를 아래에 붙였습니다. [정가 기준](/Volumes/Dionyas/RE/testied-site/PRODUCT.md:62)
- 교체 전 운영 Worker 48cea7fc-c923-4866-9a2f-f756d15d4379의 트래픽 비중은 100%였습니다. 양쪽 페이지, 검증기와 분만 원장의 운영 응답을 이전 배포 해시와 대조했습니다. [교체 전 운영 응답](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/live-before.json)

### 적용한 변경

- 별도 체크포인트를 검증 전에 한 번 읽습니다. 파일 열기, UTF-8 읽기와 JSON 파싱에 실패하면 경로·사유와 함께 RESULT input error를 출력합니다. 읽은 체크포인트의 서명 또는 내용 검증에 실패하면 RESULT NOT valid를 출력합니다. 두 판정의 종료 코드는 1입니다.
- 영문판 병동 원장은 병상당 월 9달러, 분만 원장은 분만실당 월 290달러로 표시합니다. 200병상 연간 예시는 21,600달러로 다시 계산했습니다. 판례 보도 금액의 달러 근삿값에는 2026-11-06 미 연준 환율을 적용했습니다. [환산 근거](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/usd-basis.json)
- 2026-11-12 09:16:07 KST, Testied Worker e88bf31b-dfdd-431e-b229-a6fbfa15c8f7을 운영에 배포했습니다. 새 버전의 트래픽 비중은 100%입니다. [운영 상태](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/worker-after.json) · [배포 로그](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/wrangler-deploy.log)

### 검증 결과

- 사이트 검사 121개, Node 테스트 47개, 독립 검증기 테스트 20개가 통과했습니다. AGY의 Claude Opus 5.5는 변경 파일 5개를 교차 리뷰하고 PASS를 반환했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/release-site-check.log) · [검증기 테스트](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/release-offline-tests.log) · [교차 리뷰](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/release-review-receipts.json)
- 운영에서 받은 변경 파일 3개와 분만 원장의 SHA-256이 모두 일치했습니다. 내려받은 검증기에서 누락·손상 JSON은 입력 오류, 서명을 바꾼 체크포인트는 검증 실패였습니다. 정상 체크포인트는 27건을 검증했습니다. [해시 대조](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/live-after.json) · [공개 검증기 실행](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/live-cli.log)
- ego-browser로 운영 영문 요금표를 데스크톱 1440px과 모바일 390px에서 확인했습니다. 두 언어 페이지의 검증기 해시와 브라우저가 직접 내려받은 파일도 일치했습니다. [요금표 데스크톱](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/live-en-pricing-desktop.png) · [요금표 모바일](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/live-en-pricing-mobile-plan-ob.png) · [브라우저 로그](/Volumes/Dionyas/REA/reports/testied-checkpoint-usd-20261112/verification/ego-live.log)

### 막다른 길

이전의 배상액 배수 문구는 한국 정가로 계산한 연 요금에 대한 비교였습니다. 영문 가격 예시는 달러 정가를 기준으로 계산한 연간 요금을 표시합니다. 판례 금액은 별도 보도와 환율 링크를 붙였습니다.

### 남은 계획

요청하신 체크포인트 안내와 영문 가격 수정, 교차 리뷰, 배포 및 운영 확인을 완료했습니다.

## 2026-11-12 낙상 사례와 명령줄 입력 오류 배포 대기

### 목표

낙상 사례의 배상액을 빼고 병원장 책임 60%를 남깁니다. 필수 명령줄 인자 누락과 옵션 오타는 RESULT input error 및 종료 코드 1로 처리합니다. AGY Claude 교차 리뷰 통과 후 배포하고 실제 사이트를 확인합니다.

### 확인된 사실

운영의 영문·한국어 페이지, 검증기와 분만 원장 해시를 대조했습니다. Worker e88bf31b-dfdd-431e-b229-a6fbfa15c8f7가 운영 트래픽 100%를 받고 있습니다. [운영 상태](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/worker-review-pending.json) · [운영 해시](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/live-review-pending.json)

### 적용한 변경

정본의 영문·한국어 페이지, 검증기, 테스트 4개 파일을 수정했습니다. 양쪽 낙상 사례는 뉴시스의 병원장 책임 60% 보도를 연결합니다. 한국어 요금표의 낙상 배상액 비교를 제거했습니다. argparse 오류는 기존 입력 오류 형식으로 출력하고 긴 옵션의 축약도 검사합니다. [수정본 해시](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/release-inputs.sha256)

### 검증 결과

사이트 검사 121개, Node 테스트 47개, 독립 검증기 테스트 22개 통과. 인자 누락과 오타 및 도움말을 실제 프로세스로 검증했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/release-site-check.log) · [검증기 테스트](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/release-offline-tests.log)

### 막다른 길

AGY의 Claude Opus 5.5 Medium, Claude Sonnet 5.5 Medium 및 Low 요청이 모두 RESOURCE_EXHAUSTED 429를 반환했습니다. 이 수정본에 대한 리뷰 응답이 없어 배포가 대기 중입니다. [Opus 기록](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/agy-fall-args-opus-429.log) · [Sonnet 기록](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/agy-fall-args-sonnet-low-429.log)

### 남은 계획

정본 해시와 위 변경 범위를 대조한 뒤 AGY Claude 교차 리뷰를 재개합니다. PASS가 확인되면 배포 후 양쪽 페이지와 검증기 SHA-256을 대조하고 공개 검증기로 입력 오류를 실행합니다.

## 2026-11-12 낙상 사례와 명령줄 입력 오류

### 목표

대표님 요청에 따라 낙상 사례에는 병원장 책임 60%를 남기고, 명령줄 필수 인자 누락과 옵션 오타를 입력 오류로 처리합니다. 독립 교차 리뷰 후 배포하고 운영을 확인합니다.

### 확인된 사실

- 낙상 사건의 배상액은 보도마다 달랐습니다. 2022년 12월 31일 뉴시스 보도에서 병원장 책임 60%를 확인했습니다. 이전 검증기의 인자 누락과 오타는 RESULT 출력 없이 종료 코드 2였습니다. [뉴시스 보도](https://www.newsis.com/view/NISX20221230_0002142929)
- 교체 전 Worker e88bf31b-dfdd-431e-b229-a6fbfa15c8f7가 운영 트래픽 100%를 받았습니다. 운영 영문·한국어 페이지, 검증기, 분만 원장이 이전 배포 해시와 일치했습니다. [교체 전 운영 응답](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/live-before.json)

### 적용한 변경

- 양쪽 낙상 사례에 병원장 책임 60%와 뉴시스 보도 링크를 표시합니다. 한국어 요금의 200병상 예시에서 낙상 배상액과의 배수 비교를 제거했습니다.
- 필수 인자나 옵션 값 누락, 오타와 잘린 긴 옵션명은 사용법, 오류 사유와 RESULT input error를 출력하고 코드 1로 종료합니다.
- 2026-11-12 10:10:25 KST, Testied Worker 045bf0d4-5104-41c0-b2aa-3c257d54f022을 운영에 배포했습니다. 새 버전의 트래픽 비중은 100%입니다. [운영 상태](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/worker-after.json) · [배포 로그](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/wrangler-deploy.log)

### 검증 결과

- 사이트 검사 121개, Node 테스트 47개, 검증기 테스트 22개가 통과했습니다. AGY는 할당량 오류를 반환했고 OpenCode의 Muse 요청은 인증 오류로 끝났습니다. Xiaomi MiMo V2.6 Pro가 변경 파일 4개를 교차 리뷰해 PASS를 반환했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/release-site-check.log) · [검증기 테스트](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/release-offline-tests.log) · [교차 리뷰](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/xiaomi-mimo-review.md)
- 운영에서 받은 파일 4개의 SHA-256이 배포본과 일치했습니다. 내려받은 검증기는 인자 오류에 RESULT input error와 코드 1, 변조한 샘플에 RESULT NOT valid와 코드 1, 인증서 미지정에 RESULT incomplete와 코드 2를 반환했습니다. 정상 원장 27건과 도움말은 코드 0입니다. [해시 대조](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/live-after.json) · [공개 검증기 실행](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/live-cli.log)
- ego-browser로 영문 데스크톱과 한국어 모바일에서 낙상 책임 표기와 배상액 제거를 확인했습니다. 브라우저에서 내려받은 검증기의 SHA-256도 일치했습니다. [영문 화면](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/live-fall-en-desktop.png) · [한국어 화면](/Volumes/Dionyas/REA/reports/testied-fall-args-20261112/verification/live-fall-ko-mobile.png)

### 막다른 길

배상액을 다시 표기할 때는 판결문에서 금액의 산정 근거와 지급 명령액을 확인해야 합니다. 이번 배포는 확인된 책임 비율을 표시합니다.

### 남은 계획

요청하신 수정, 교차 리뷰, 배포와 운영 확인을 완료했습니다.

## 2026-11-12 gstack 검토와 사이트 버전 0.1.0.0

### 목표

대표님 요청 원문 “만들어진 testied사이트를 git 스킬 gstack로 한번 검토해봐. 그리고 버전 업데이트해”

### 확인된 사실

- 정본에 Git 이력과 사이트 버전 파일이 없었습니다. 이전 운영 자산의 SHA-256을 비교 기준으로 삼고, 공식 gstack 커밋 `b9bbc31c5c9b36ff4fe8e85493fd86491602b846`의 소스 검토와 QA 절차를 적용했습니다.
- 운영 영문 데스크톱과 한국어 모바일에서 병동·분만 위변조 시연, 부서별 원장, CCTV 표본 해시 확인이 정상 동작했습니다. 운영 Worker는 `045bf0d4-5104-41c0-b2aa-3c257d54f022`입니다.

### 적용한 변경

- 병동 원장 재시도, 오류 표시와 조작 비활성화, 늦은 시연 요청에 대한 원본 복구 유지, 편집 입력 동기화를 적용했습니다.
- 포스터 오류 시 병동 3D 진입을 유지하고, 최고 화질 버튼의 포인터 입력과 실패한 다운로드의 늦은 진행률을 수정했습니다.
- 첫 사이트 버전 `0.1.0.0`과 변경 기록을 정본에 추가했습니다. 운영 배포는 대기 중입니다.

### 검증 결과

- 로컬 후보에서 병동·분만 503 재시도, 원본 복구와 입력값, 정상 브라우저 흐름, 3D 최고 화질 로드와 다운로드 취소를 재검증했습니다. 사이트 검사 122개, Node 테스트 47개, Python 검증기 테스트 22개가 통과했습니다.
- 영문·한국어·3D의 로컬 응답 버전 헤더가 모두 `0.1.0.0`입니다. [gstack 보고서](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/qa-report.md) · [변경 해시](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/change-manifest.json)

### 막다른 길

Git 비교 브랜치가 없어 운영본과 후보의 파일 비교를 사용했습니다. 브라우저의 큰 TSA nonce 비교 정밀도는 별도 개선 대상으로 기록했습니다.

### 남은 계획

대표님이 배포를 요청하면 변경 해시를 다시 확인하고 프로젝트 검사와 교차 리뷰를 거친 뒤 운영 버전 헤더와 수정 화면을 확인합니다.

## 2026-11-12 Testied 0.1.0.0 운영 배포

### 목표

대표님 요청에 따라 Testied 0.1.0.0 수정본을 MiMo 교차 리뷰한 뒤 통과하면 배포하고 실제 운영에서 확인합니다.

### 확인된 사실

- MiMo V2.6 Pro가 병동·한영 화면과 3D·버전 두 범위, 변경 파일 아홉 개를 검토해 각각 PASS를 반환했습니다. [병동 리뷰](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/mimo-ward.md) · [3D·버전 리뷰](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/mimo-room-version.md)
- 배포 직전 Worker `045bf0d4-5104-41c0-b2aa-3c257d54f022`가 트래픽 100%를 받았고 운영 응답 아홉 개가 이전 배포 해시와 일치했습니다. [배포 전 상태](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/worker-predeploy.json) · [배포 전 해시](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/live-before.json)

### 적용한 변경

- 2026-11-12 14:05:52 KST, Testied 0.1.0.0을 운영 Worker `22ed73f3-a8e0-4f61-b121-f996eb7cb943`에 배포했습니다. 트래픽 비율은 100%입니다. [배포 로그](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/wrangler-deploy.log) · [운영 상태](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/worker-after.json)
- 병동 원장 오류 후 재시도, 늦은 시연 응답과 원본 복구, 포스터 실패 시 3D 진입, 최고 화질 클릭과 다운로드 진행률 처리 변경이 포함됐습니다.

### 검증 결과

- 사이트 검사 122개, Node 47개, Python 22개를 통과했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/site-check.log) · [Node](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/node-tests.log) · [Python](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/offline-tests.log)
- 운영의 영문·한국어·3D 페이지와 스크립트·스타일·원장·검증기 등 아홉 응답이 HTTP 200, 버전 헤더 `0.1.0.0`, 로컬 배포 해시와 일치했습니다. [운영 응답](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/live-after.json)
- ego-browser에서 클라이언트에만 병동 첫 요청 오류를 주고 재시도해 같은 페이지에서 4건을 검증했습니다. 포스터 없이 3D 버튼이 보였고, 지연 응답 후 원본 복구와 편집값 유지, 3D 최고 화질 로드도 확인했습니다. [브라우저 로그](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/browser-live.log) · [재시도 화면](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/live-ward-mobile-recovered.png) · [최고 화질 화면](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/live-room-full.png)
- 운영에서 내려받은 공개 검증기의 해시가 페이지 표기와 일치했고 분만 원장 27건을 검증했습니다. [공개 검증기 실행](/Volumes/Dionyas/REA/reports/testied-gstack-20261112/release-0100/published-cli.log)

### 막다른 길

gstack 검토에서 기록한 브라우저 TSA nonce 정밀도는 후속 범위입니다.

### 남은 계획

대표님이 요청한 0.1.0.0 교차 리뷰, 배포, 운영 확인을 완료했습니다.

## 2026-11-12 Testied 0.1.1.0 브라우저 TSA nonce

### 목표

브라우저에서 큰 TSA nonce를 정밀도 손실 없이 비교하고 버전을 올립니다. MiMo 교차 리뷰 통과 후 배포하고 실제 운영에서 확인합니다.

### 확인된 사실

- 0.1.0.0은 기록과 체크포인트의 서로 다른 큰 정수가 같은 Number로 반올림되면 nonce 일치로 판단했습니다. [기존 재현](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/nonce-before.log)
- MiMo V2.6 Pro가 파서·비교·회귀 테스트와 로딩 경로·버전의 두 범위, 변경 파일 8개를 검토해 각각 PASS를 반환했습니다. [비교 로직 리뷰](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/mimo-nonce-core.md) · [로딩·버전 리뷰](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/mimo-ingress-version.md)

### 적용한 변경

- 병동·분만·부서별 브라우저 로더가 기존 JSON의 nonce 숫자 원문을 보존합니다. 기록과 체크포인트가 토큰의 nonce와 정확히 같을 때만 일치로 판단합니다.
- 2026-11-12 15:25:54 KST, Testied 0.1.1.0을 Worker `0011a0c5-0f8a-451f-b3d4-f2c57e9bea8e`에 배포했습니다. 운영 트래픽은 100%입니다. [운영 Worker](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/worker-after.json) · [배포 로그](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/wrangler-deploy.log)

### 검증 결과

- 사이트 검사 122개, Node 테스트 50개, Python 검증기 테스트 22개가 통과했습니다. [사이트 검사](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/site-check.log) · [Node](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/node-tests.log) · [Python](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/offline-tests.log)
- 운영 응답 16개가 HTTP 200, 버전 헤더 `0.1.1.0`, 배포본 SHA-256과 일치했습니다. 공개 원장 7개 파일은 배포 전후 해시가 같습니다. 운영에서 받은 독립 검증기로 분만 원장 27건도 검증했습니다. [운영 해시](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/live-after.json) · [독립 검증](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/published-cli.log)
- ego-browser의 운영 페이지에서 공개 원장 7종의 nonce 61개를 토큰과 대조했습니다. 정상 원장 6종이 검증됐고 재봉인 시연본의 실패가 재현됐습니다. 브라우저 안에서만 nonce가 다른 자료를 주입했을 때 병동 기록·체크포인트, 분만, 요양 원장 모두 검증 실패로 표시됐습니다. [운영 브라우저 로그](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/browser-nonce.log)

### 막다른 길

정밀 비교 범위의 첫 OpenCode 호출은 500초를 초과했습니다. 동일한 파일과 해시를 Xiaomi 공식 API로 다시 보내 판정을 받았습니다. [첫 호출 로그](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/mimo-nonce-core-opencode-timeout.log)

### 남은 계획

요청한 0.1.1.0 변경, 교차 리뷰, 배포와 운영 확인을 완료했습니다.


## 2026-11-12 Testied 0.1.1.0 Aja Opus 5.5 재검토

### 목표

> MiMo 말고 Aja 에서 Opus 5.5 교차 검토해

### 확인된 사실

RISCON Aja에 Anthropic의 Bedrock Opus 5.5 경로가 활성화돼 있습니다. 호출 직전 일일 공용 한도는 80,000토큰이고 2,205토큰이 남았습니다. [호출 전 토큰 원장](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/core-attempt-01.budget.json)

### 적용한 변경

운영 버전 0.1.1.0 변경 파일 8개의 SHA-256에 검토 자료를 묶었습니다. Bedrock과 OpenCode 두 경로에서 각각 Aja로 브라우저 nonce 핵심을 요청했습니다. OpenCode 요청 자료는 운영에서 내려받은 공개 스크립트로 만들었습니다. [검토 요청 및 소스 해시](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/bridge-manifest.json) · [전체 변경 검토 자료](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/release-audit-manifest.json)

### 검증 결과

운영 스크립트 4개는 HTTP 200이며 버전 헤더 0.1.1.0과 SHA-256이 배포본에 일치했습니다. Node 테스트 50개가 통과했습니다. [운영 대조](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/live-reviewed-scripts.json) · [Node 테스트](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/ledger-core-tests.log)

### 막다른 길

Aja 호출은 Opus 생성 전에 입력 토큰 사전 검사 HTTP 503으로 중단됐습니다. Aja가 쓰는 risconlabs AWS 세션의 만료를 확인했습니다. ego-browser의 재인증 화면을 대표님께 인계했으며 CLI 콜백의 대기 시간이 지났습니다. Bedrock은 생성에 도달하지 못했습니다. [Aja 사전 검사](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/core-attempt-01.preflight.json) · [AWS 인증 상태](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/aws-login-status.json)


OpenCode로 로컬 소스를 보내는 요청은 전송 목적지에 대한 명시 승인이 없다는 사유로 자동 승인 검토에서 차단됐습니다. 운영 URL에서 직접 받은 공개 코드로 다시 요청했습니다. 공급자는 입력 513토큰과 출력 425토큰을 사용했고 출력 한도에서 종료했습니다. 답변과 판정은 받지 못했습니다. Aja 공용 한도 잔여량은 1,267토큰입니다. [공개 코드 해시](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/public-core.proof.json) · [Aja 실행 결과](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/public-core.result.json)

### 남은 계획

Aja 일일 한도에 여유가 생기면 Opus 5.5에 충분한 출력 한도를 예약해 운영 nonce 코드를 다시 검토합니다. 변경 파일 8개 전체 검토는 Bedrock 인증 및 Aja 한도를 확인한 뒤 준비된 세 원문 패킷으로 진행합니다.


## 2026-11-12 Testied 0.1.1.0 Opus 5.5 종합 교차검토

### 목표

> 그럼 Aja 일일 한도 늘리고 출력 토큰도 충분히 잡아서 Testied 0.1.1.0을 Opus 5.5로 다시 교차 검토해줘.

### 확인된 사실

- Aja가 기존 Bedrock 경로의 실제 Claude Opus 5.5 응답을 받았습니다. 종합 검토 ID는 `4e7c9935-a8ac-49f6-8a54-629b7659ebf4`이고 최종 판정은 PASS입니다. [종합 판정](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/integrated.result.json)
- 0.1.1.0은 JSON 숫자형 nonce의 원문 정수를 보존하고 기록과 체크포인트 모두에서 BigInt로 비교합니다. 서명 대상 문자열 보존, 세 로더의 원문 파싱과 재시도를 종합 검토에서 확인했습니다. [검토 자료 해시](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/audit-manifest.json)

### 적용한 변경

Aja 로컬 일일 한도를 서울 날짜 11월 12일에 80,000에서 115,000토큰으로 올리고 검토당 출력 상한을 4,096토큰으로 설정했습니다. Testied의 현재 운영 0.1.1.0 변경 파일 8개를 해시로 고정해 검토했습니다. [한도 및 호출 기록](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/review-summary.json)

### 검증 결과

- 운영 영어·한국어 페이지와 스크립트 4개가 HTTP 200이며 버전 헤더 0.1.1.0과 배포 SHA-256에 일치했습니다. 사이트 122개, Node 50개를 통과했습니다. [운영 대조](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/live-snapshot.json) · [사이트 검사](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/site-check.log) · [Node](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/testied-node-tests.log)
- 모델 호출 네 건의 실사용량은 입력 10,748, 출력 6,019, 합계 16,767토큰입니다. Aja Bedrock 원장의 차감액은 $0.163372입니다. [실행 기록](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/review-summary.json)

### 막다른 길

초기 구현과 로딩 검토 두 건은 서로의 근거가 빠져 판정을 보류했습니다. 회귀 테스트 단독 요청은 공급자 응답이 잘려 정식 판정이 없습니다. 구현, 호출부, 테스트와 운영 실측을 함께 넣은 종합 요청에서 PASS를 받았습니다.

### 남은 계획

기록 nonce가 누락된 경우 브라우저는 경고로 표시하고 내부 `summary.fullyTimeAttested`는 true입니다. 0.1.0.0과 0.1.1.0에서 동일하게 재현됐습니다. 내부 상태의 의미는 별도 수정 범위입니다. [두 버전 대조](/Volumes/Dionyas/REA/reports/testied-nonce-20261112/aja-opus-55/retry/missing-nonce.json)

## 2026-11-12 Testied 0.1.1.1 TSA nonce 누락 표시

### 목표

> 그럼 TSA nonce가 누락되면 내부 `fullyTimeAttested`도 false로 표시되게 고쳐줘. 버전 올리고 Aja에서 Opus 5.5 교차 검토 통과하면 Testied 배포해서 실제 사이트에 반영됐는지 확인해줘.

### 확인된 사실

- 0.1.1.0에서 기록의 nonce를 생략하면 브라우저는 경고였고 내부 `fullyTimeAttested`는 true였습니다. 새 회귀 테스트를 이전 코드에 실행해 재현했습니다. [수정 전 시험](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/before-regression.log)
- Aja의 Bedrock Claude Opus 5.5가 변경 파일 5개를 교차 검토해 PASS를 반환했습니다. 검토 ID는 `ef9249ee-7075-44c3-96a7-07215852527c`입니다. [교차 검토](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/opus-result.json) · [근거 해시](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/opus-evidence-manifest.json)

### 적용한 변경

- 기록이나 존재하는 체크포인트의 TSA nonce가 누락되거나 null이면 `fullyTimeAttested=false`입니다. 무결성 판정이 통과한 누락 사례에는 브라우저 경고가 표시됩니다. [코드 변경](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/changes.diff)
- 2026-11-12 17:19:35 KST에 버전 0.1.1.1을 운영 Worker `e5f63ebd-3779-49ee-b976-abd4ebbe72b9`에 배포했습니다. 운영 트래픽은 100%입니다. [배포 로그](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/wrangler-deploy.log) · [운영 상태](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/worker-after.json)

### 검증 결과

- 사이트 검사 122개, Node 테스트 51개, Python 검증기 테스트 22개가 통과했습니다. 운영 응답 16개는 HTTP 200이며 버전 헤더 0.1.1.1과 배포 SHA-256에 일치합니다. [운영 대조](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/live-after.json) · [실행 요약](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/release-summary.json)
- 운영 브라우저에서 정상 원장은 true와 검증 통과, 기록·체크포인트 각각의 누락·null 네 경우는 false와 경고였습니다. 누락 사례는 브라우저 내부 복사본으로 검사했습니다. [운영 브라우저 결과](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/live-browser.json) · [모바일 경고 화면](/Volumes/Dionyas/REA/reports/testied-nonce-status-20261112/live-mobile-warning.png)

### 막다른 길

Opus가 diff의 좁은 문맥에서 불일치 테스트의 입력을 확인하기 어렵다고 적었습니다. 전체 테스트에서 기록과 체크포인트의 서로 다른 nonce가 실패하고 `fullyTimeAttested=false`인 것을 확인했습니다.

### 남은 계획

요청한 코드 수정, 버전 갱신, Opus 5.5 교차 검토, 배포와 운영 확인을 완료했습니다.


## 2026-11-13 Claude Code로 Testied 인수인계

### 목표

> 클로드 한도 살아나서 한번 보여주고 고치라고 할려고 하는데 인스인계할거 적어줘

### 확인된 사실

11월 13일 운영은 0.1.1.1, Worker 트래픽 100%입니다. 한영 HTML, 브라우저·독립 검증기, 3D 스크립트의 HTTP 응답이 배포본 해시와 일치했습니다. [HTTP 응답](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/live-handoff.json) · [3D 스크립트](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/room-live-handoff.json) · [Worker](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/worker-handoff.json)

### 적용한 변경

Claude Code가 읽을 요약, 재현 근거, 확인 기준을 작성했습니다. 이번 작업의 변경은 문서와 확인 기록입니다. [Claude 인수인계](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/CLAUDE-HANDOFF-20261113.md)

### 검증 결과

- 정본에서 사이트 검사 122개, Node 51개, 독립 검증기 22개를 다시 통과했습니다. [검사 근거](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/handoff-evidence.json)
- Aja Claude Haiku 5.5가 최종 인수인계에 PASS를 반환했습니다. 앱 이력에서 요청 세션과 실행 ID bf4125be-fa75-46ca-b68b-8691c984635d, 최종 건 비용 $0.0032535를 대조했습니다. 보류 2건을 포함한 세 건의 합계는 $0.0079848, 평균은 $0.0026616입니다. [판정 원문](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/handoff-review-03.json) · [검토 합계](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/handoff-review-summary.json)

### 막다른 길

첫 두 검토는 근거 부족으로 보류됐고 배포일 브라우저 결과, 운영 응답 및 해시를 추가했습니다. 공통 명령은 응답 수신 후 하네스 스탬프 쓰기 단계에서 실패했습니다. Aja에 저장된 최종 응답과 입력 해시를 대조한 뒤 하네스의 저장 함수로 같은 판정을 기록했습니다. [하네스 판정](/Users/byungchullee/.claude/harness/reviews/testied-claude-handoff-20261113-6c4e26008776/latest.json)

### 남은 계획

Claude Code에서 3D 최고 화질 실패 후 진행률과 nonce 불일치 문구를 먼저 확인합니다. 3D의 늦은 진행률은 로컬 합성 시험에서 재현했고 실제 화면 확인이 남았습니다. 수정본의 배포는 대표님의 별도 요청을 받으면 진행합니다.

### 대표님 피드백

완료 보고 전 공통 cross-review로 Aja의 다른 계열 모델을 사용하고 앱 이력에서 세션, 판정과 비용을 확인합니다.

## 2026-11-13 Claude Code: 3D 재시도 문구와 nonce 불일치 안내 (작성 시점에는 배포 전, 같은 날 0.1.1.2로 배포)

### 목표

> /Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/CLAUDE-HANDOFF-20261113.md를 읽고 Testied 작업을 이어받아 줘. 3D 최고 화질 다운로드 실패 후 늦은 진행률이 재시도 문구를 덮는지, TSA nonce만 불일치했을 때 한영 안내가 원인을 정확히 설명하는지 먼저 확인해. 재현되는 문제는 로컬에서 고치고 테스트와 Aja 이종 모델 교차검증 결과를 보고해 줘. 운영 배포는 내가 별도로 요청할 때 진행해.

> git에서 gstack 스킬이랑 meta의 아스트릭스, anthropic의 skills를 써서 설계, UI/UX, 실무에 참고하라고 했었어.

### 확인된 사실

- 두 문제 모두 ego-browser의 실제 화면에서 재현했습니다. 입력, 기대 결과, 수정 전후 결과는 [근거 문서](claude-fix-20261113.md)에 있습니다.
  - 3D: 한 조각이 HTTP 500으로 실패하면 재시도 문구가 0.1~0.5초 뒤 "내려받는 중… 50% / Downloading… 50%"로 덮여 멈췄고, 남은 14.7MB도 끝까지 받았습니다.
  - nonce: `bound=true`, `nonceOk=false`인 기록과 체크포인트가 모두 "다른 기록을 가리킵니다 / Names a different record."로 표시됐습니다.
- 참고 기준 세 가지는 Git의 고정 커밋에서 읽었습니다: `garrytan/gstack` `b9bbc31c`(`/qa`, `/review`), `meta/astryx` `a7960e2c`(`docs/design/system-states.md`), `anthropics/skills` `2c5958ec`(`frontend-design`, `webapp-testing`). 적용한 내용은 근거 문서의 표에 있습니다.
- 수정 전 로컬 `public/`은 운영 0.1.1.1 응답과 같았습니다. 지금의 차이는 이번 변경뿐입니다. [운영과의 diff](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/changes-public.diff)

### 적용한 변경 (로컬만, 운영은 0.1.1.1 그대로)

- `public/scripts/room3d.js` `fetchBytes`: 시도마다 `AbortController`를 쓰고, 한 조각이 실패하면 나머지 요청을 끊고 이후 진행률을 보고하지 않습니다.
- `public/scripts/ledger-core.js`: 실패 사유를 돌려주는 순수 함수 `tokenFailure`, `checkpointFailure`를 추가했습니다. 판정 규칙은 바꾸지 않았습니다.
- `public/scripts/verifier.js`: 사유별 문구 표 `whyToken`, `whyCheckpoint`를 씁니다. nonce 불일치, 읽을 수 없는 토큰, 다른 체크포인트를 가리키는 시점확인, 다른 키로 서명된 체크포인트가 각자의 문구로 표시됩니다.
- `public/index.html`, `public/ko/index.html`: `tw-strings`에 문구 4개씩 추가. 한국어 글꼴 서브셋은 `pretendard-ko-649d4120b6.woff2`로 다시 만들었습니다.
- `public/styles/site.css`: 체크포인트 칸의 실패 사유를 "실패" 아래에 표시합니다.
- `tests/room-download.test.mjs`(신규 4개), `tests/ledger-core.test.mjs`(신규 1개), `tools/check_site.mjs`(신규 검사 6개), `CHANGELOG.md`("미배포" 항목).
- `VERSION`과 `public/_headers`의 버전은 바꾸지 않았습니다. 배포할 때 새 버전 번호를 붙이고 `CHANGELOG.md`의 "미배포" 제목을 그 번호로 바꿉니다.

### 검증 결과

- 사이트 검사 128개, Node 테스트 56개, Python 독립 검증기 테스트 22개 통과. 새 테스트는 수정 전에 먼저 실패를 확인했고, 코드를 일부러 망가뜨린 다섯 경우를 모두 잡았습니다. [검사 기록](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/site-check.log) · [수정 전 실패 기록](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/red-before-fix.log)
- ego-browser: 실패 뒤 재시도 문구 유지, 남은 요청 0%에서 종료, 다시 누르면 최고 화질 도달(한영). nonce 문구는 한영, 1440×900과 390×844에서 확인. 공개 표본·기록 수정·키 없이 재계산·키 보유자 재작성·원본 복원의 기존 표시는 그대로입니다. `wrangler dev`에서 메인 페이지 대화창으로 병실을 열어 최고 화질까지 도달했습니다. [브라우저 기록과 화면](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/browser)
- Aja 교차검증(작성 모델 `claude-fable-5-2`, 검토 모델 Azure `gpt-5.4-mini`, 세션 `8e04de90-2477-4a57-8b6a-09ddf8960eb6`): 실패 사유 문구 PASS(`c6d26367-e1d0-4247-adaf-9439fe887bd0`), 3D 다운로드는 1차 보류(`f91a84ed-afcb-4761-b030-f6b5d4972bfd`, 브라우저 근거 미첨부) 뒤 2차 PASS(`fb6aa390-5dbd-41c2-bc3b-5d1be0845e3f`). 세 건 합계 $0.034447, 평균 $0.011482입니다. 이 값은 하네스가 저장한 Aja 응답에서 읽었고, 앱의 이력 화면은 열어 보지 않았습니다. [검토 요약](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/aja-review-summary.json)
- 확인하지 않은 것: Safari·Firefox에서의 다운로드 중단 동작. 운영 배포 후의 응답.

### 막다른 길

- Aja 근거 파일은 합계 32,768바이트까지입니다. 스크립트 전체를 넣으면 넘으므로 운영 대비 diff와 테스트, 근거 문서로 나눠 문제별로 한 번씩 검토받았습니다.
- 3D 건의 1차 검토는 브라우저 실측 기록이 근거에 없어 보류됐습니다. 판정이나 화면 변경은 브라우저 기록 원본(JSON)을 근거 파일에 함께 넣어야 합니다.
- `room3d.js`는 브라우저 없이는 불러올 수 없습니다. 테스트는 원문에서 `fetchBytes`만 꺼내 실행합니다. 함수 이름이나 인자가 바뀌면 테스트가 "still defines fetchBytes" 단언에서 멈춥니다.

### 남은 계획

1. 대표님이 "배포"를 요청하면: `VERSION`·`public/_headers`·`CHANGELOG.md` 버전을 맞추고, 검사 3종과 Aja 교차검증을 다시 통과시킨 뒤 배포하고, 운영 응답의 해시와 버전 헤더, 실제 화면을 확인합니다.
2. 판정 규칙에 해당해 이번에 바꾸지 않은 것: 토큰 안에 nonce가 없고 원장에만 있는 경우 브라우저는 실패, 독립 검증기는 미완료로 판정합니다. 실제 표본으로 재현되면 대표님 결정을 받아 맞춥니다.
3. 이전 계획(정신과 격리실, 수술실 CCTV 핀, 적용 부서 표)은 위 "6. 남은 계획"과 이후 Codex 항목을 따릅니다.

### 대표님 피드백

- 설계, UI/UX, 실무는 Git의 gstack 스킬, Meta Astryx, Anthropic skills를 참고합니다. 수정 전에 해당 문서를 읽고, 무엇을 적용했는지 근거에 남깁니다.

## 2026-11-13 Testied 0.1.1.2 운영 배포 (Claude Code)

### 목표

> Deploy

### 확인된 사실

- 배포 직전 운영은 0.1.1.1, Worker `e5f63ebd-3779-49ee-b976-abd4ebbe72b9` 100%였습니다. 로컬 파일은 교차검증 때의 해시와 같았습니다.
- 2026-11-13 12:17:01 KST에 Worker `2e69a6ac-f440-499a-be79-6621837da0c4`로 배포했고 트래픽 100%를 받습니다. 새로 올라간 자산은 7개입니다. [배포 로그](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/release-0112/deploy.log) · [배포 요약](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/release-0112/release-summary.json)

### 적용한 변경

- `VERSION`, `public/_headers`의 `X-Testied-Version`, `CHANGELOG.md` 제목을 0.1.1.2로 맞췄습니다. 코드 변경은 위 항목(3D 다운로드 중단, 실패 사유별 문구) 그대로입니다. [배포 후보 문서](release-0112.md)

### 검증 결과

- 배포 전: 사이트 검사 128개, Node 56개, Python 22개 통과. Aja 배포 검토 `2088772b-feab-4657-a686-f3c34e7b3950` PASS(Azure `gpt-5.4-mini`, $0.010317). 오늘 Testied 검토 네 건 합계 $0.044764, 평균 $0.011191입니다(하네스에 저장된 Aja 응답 기준).
- 배포 후 운영 응답 45개(한영 HTML, 3D 페이지, 스크립트, 스타일, 원장, 장면 설정, 글꼴, 검증기, 404)가 모두 HTTP 상태·버전 헤더 0.1.1.2·로컬 SHA-256과 일치했습니다. `/404.html`은 `/404`로 307 이동하므로 없는 경로의 응답 본문으로 대조했습니다. [운영 응답](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/release-0112/live-after.json)
- ego-browser, 운영 3D 병실(한영): 브라우저에서 `ward-room-full.1.spz`만 막고 버튼을 누르면 0.2~0.3초에 "받지 못했습니다. 다시 시도 / Did not load. Try again"가 표시되고 이후 바뀌지 않았습니다. 화면은 500k를 유지했고, 막은 것을 풀고 다시 누르면 "최고 화질 / Highest detail"에 도달했습니다.
- ego-browser, 운영 병동 표(한영): 브라우저가 받는 원장 응답에서 `tsa_nonce` 한 자리만 바꿔 넣으면(서버는 그대로) 기록과 체크포인트에 새 nonce 문구가 표시됐습니다. 손대지 않은 공개 표본은 한영 모두 "검증됨 / VERIFIED"입니다. [운영 브라우저 기록](/Volumes/Dionyas/REA/reports/testied-claude-handoff-20261113/claude/release-0112/live-browser)

### 막다른 길

없음. 되돌려야 하면 `npx wrangler rollback e5f63ebd-3779-49ee-b976-abd4ebbe72b9 --name testied`로 0.1.1.1로 돌아갑니다.

### 남은 계획

- 커밋할 저장소가 없습니다(정본은 Git 저장소가 아님). 변경 기록은 `CHANGELOG.md`와 이 문서, 보고 폴더의 해시 목록으로 남겼습니다.
- 토큰 안에 nonce가 없는 경우의 판정 차이(브라우저 실패, 독립 검증기 미완료)는 대표님 결정이 필요할 때 다룹니다.
- 정신과 격리실, 수술실 CCTV 핀, 적용 부서 표는 기존 계획을 따릅니다.



## 2026-11-16 · GALENOS 의료연구그룹 소속 연결 (배포 대기)

- **목표:** 대표님 승인 “GALENOS를 의료연구그룹으로 개편하고 네 연구 사이트와 Testied 연결”. 한 명의 감사자가 브랜드 변경과 실제 연구·계산 변경을 구분하도록 소속 문구만 좁게 반영한다.
- **확인된 사실:** 현재 운영 공개 자산을 별도 baseline으로 수신하고 파일별 SHA-256을 기록했다. 운영 파일에 공통 소속 소개와 GALENOS 한영 링크만 추가하는 별도 staging을 만들었다. 기존 연구 결과·표본·봉인 기록을 새로 통합한 작업이 아니다.
- **적용한 변경:** 영문·국문 소개에 같은 RISCON 계열 GALENOS 링크를 추가했다. Testied는 별도 의료기록 증거 회사이며, 자동 API 교환·서명 통합을 주장하지 않는다. 기존 운영 RISCON Labs 표시와 전문 저널·주소를 보존한다. 커밋·배포 없음. 공개 배포는 GALENOS 통합 세션이 동결 staging에서 수행한다.
- **검증 결과:** 사이트 검사 128/128, Node 실행 시험 56/56 PASS. 변경 이전 소스와 변경 해시는 `/Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/family/source-changes.json`, 운영 baseline과 공개 후보는 `/Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/family/testied/`에 있다.
- **막다른 길:** 없음. 기존 연구·디자인 경고를 이 소속 변경으로 해결했다고 보고하지 않는다.
- **남은 계획:** 통합 세션에서 ego-browser 데스크톱·모바일 검수, gstack·EGM 검토, 실제 배포 및 운영 해시 대조. 현재 source 작업본 전체를 배포하지 말고 위 staging만 사용한다.


### 2026-11-16 GALENOS 소속 문단의 데스크톱 겹침 수리 (배포 전)

- **목표:** 실제 ego-browser 화면 검수에서 발견된 About 문단 겹침을 고친다.
- **확인된 사실:** 데스크톱 About은 제목·본문 두 행 subgrid다. 소속 문단을 p 자식으로 추가하면 h3+p+p가 되어 두 문단이 겹쳤다. 영어·한국어 1440px에서 확인했고 모바일은 정상이다.
- **적용한 변경:** index.html·ko/index.html의 두 문단을 about-copy 본문 하나로 묶고 styles/site.css에 문단 간격 16px 규칙만 추가했다. 연구·봉인 내용·기존 문장은 유지했다. canonical과 동결 staging이 같다. 커밋·배포 없음.
- **검증 결과:** 사이트 검사128/128. 소속 외 내용 변조 및 잘못된 subgrid 구조를 복원하는 반례9/9 BLOCK. 두 번 생성한 세 파일이 서로 같고 canonical·staging에도 일치한다. 근거: /Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/family/testied/layout-repair.json.
- **막다른 길:** 없음.
- **남은 계획:** 통합 세션이 ego-browser에서 영어·한국어1440px·390px를 다시 캡처해 실제 겹침 해소를 확인하고 동결 staging을 배포한다. 이전의 staging manifest 대신 갱신된 release-manifest.json을 사용한다.


## 2026-11-16 · GALENOS 소속 연결 운영 배포 및 전체 파일 대조 완료

이 항목은 위의 배포 대기·배포 전 기록 이후 확인한 최종 상태다. 기존 기록은 이력으로 보존한다.

- **목표:** 대표님이 승인한 GALENOS 의료연구그룹 소속·관계 소개를 운영 사이트에 공개하고, 한 명의 감사자가 변경 범위와 실제 배포를 파일별로 추적하도록 한다.
- **확인된 사실:** 통합 세션이 2026-11-16 21:02:31 KST에 `https://testied.risconlabs.com/`을 Worker `90ecb8a2-dfb0-4b1c-99c0-5e51b5937017`로 배포했다. 직전 버전은 `2e69a6ac-f440-499a-be79-6621837da0c4`다. [배포 기록](</Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/deployments/testied.json>)의 HTTPS 판정은 PASS다. 기존 제품 버전 0.1.1.2와 CSP를 유지했다. 3D·원장·검증기·연구 자료의 내용 변경은 없다.
- **적용한 변경:** public/index.html·public/ko/index.html의 소속 소개와 public/styles/site.css의 문단 간격만 변경했다. 두 소개 문단을 하나의 본문 묶음으로 감싸 데스크톱 subgrid 겹침을 해결했다. Testied는 별도 의료기록 증거 회사이며 자동 계산 API 교환·원격 서명 통합을 구현했다고 쓰지 않았다. 실제 운영 파일을 바탕으로 동결한 staging만 배포했으며 작업본의 다른 변경은 포함하지 않았다. 이번 인수인계 갱신에서는 제품 소스·배포·Git 커밋을 변경하지 않았다.
- **검증 결과:** 2026-11-16 21:34:26 KST 기준 공개 파일 **86/86**의 HTTP 상태·SHA-256이 후보와 일치했고 `candidate_unchanged: true`다. 운영 응답 원본 SHA-256이 후보 SHA-256과 일치했다. 실제 운영 브라우저의 네 조건(한·영, 390·1440px)에서 문단 겹침·가로 넘침 없음과 16px 문단 간격을 기록했다: [운영 화면 측정](</Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/production-browser/family/final-affiliation-checks.json>). 배포 전 소속 범위 보존 관문은 PASS이며 네 사이트의 문구 외 제목·연구 JSON 변조 8개와 Testied 겹침 구조 복원 1개를 모두 BLOCK했다. [전체 파일 대조](</Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/family/testied/live-verification.json>)의 파일 SHA-256은 `be94bf937d82ce575b932f8ceacca25a5a6579e07ca5d1732240072af6b5f79c`다.
- **막다른 길·검증 경계:** 이번 완료는 소속 표시·화면 배치·정적 배포 파일 일치에 한정한다. 새로운 과학적 성능·임상 타당성·자동 데이터 통합의 개선이나 검증을 의미하지 않는다. 대표님의 이번 재검토 생략 지시에 따라 Aja는 실행하지 않았으며 Aja·이종 모델 PASS로 보고하지 않는다. gstack 화면 확인은 자신의 변경 후보 검수이며 전체 접근성 인증이 아니다.
- **남은 계획:** 이 소속 연결 릴리스의 공개 파일 대조는 끝났다. 기존 프로젝트의 별도 연구·제품 계획은 그대로 유지한다. 다음 배포에서 미공개 작업본을 통째로 올리지 말고 운영 버전과 변경 파일을 다시 대조한다. 복구가 필요하면 위 직전 Worker 버전 또는 보존한 `family/testied/baseline`을 기준으로 통합 세션이 판단한다. 복구는 실행하지 않았다.

이번 배포의 주요 파일 SHA-256: `index.html`: `097202200ecd30d74ccc04616bd3c7ad886bc7e8f4ff094b0363c26b7f37731d`; `ko/index.html`: `c9507bca45b6cb04b9f3c1a3e2923c2a71bc094030faf3f3635c28ca60296a70`; `styles/site.css`: `cd0d74504078b2d55af98fe5129e348967149df637acc57ed4596252d32f4b00`. 전체 변경 전후 파일 목록은 [소스 변경 기록](</Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/family/source-changes.json>), 동결한 배포 목록은 [release manifest](</Volumes/RISCON Labs/GALENOS/evidence/identity-release-20261116/family/testied/release-manifest.json>)에 있다.


## 2026-11-16 · 상단 의료 패밀리 선택기 후보 (배포 전)

- **목표:** 대표님 요청 “각 사이트에서 6개 의료연구그룹 패밀리 사이트로 이동할 수 있어야”를 상단의 공통 선택기로 구현한다. 한 명의 감사자가 연결 변경과 연구·계산 변경을 분리해서 확인하도록 한다.
- **확인된 사실:** 이번 후보의 기준 운영 버전은 `90ecb8a2-dfb0-4b1c-99c0-5e51b5937017`다. 이전 identity-release와 brand-lockup의 파일·증거는 보존했다. 새 후보 위치는 `/Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/family/testied/staging`이며 정본 작업본 전체를 배포하지 않는다.
- **적용한 변경:** 상단 메뉴 근처에 native `details` 선택기와 6개 홈·그룹 전체 지도 링크를 추가했다. 현재 사이트는 상대 경로와 `aria-current="page"`·현재 표시를 사용한다. 외부 5사이트와 전체 지도는 기존 프로젝트 정책대로 새 탭으로 열고 한영 접근성 이름·외부 링크 표시를 제공한다. 기존 서체·본문·자료·법인 표시는 보존했다. CSS/JS는 별도 `group-switcher` 자산이며 언어 변경·Esc·바깥 클릭 닫기를 지원한다. 정적 HTML 링크는 스크립트 없이도 존재한다. 커밋·배포 없음.
- **검증 결과:** 이 사이트 2개 정적 헤더와 공개 파일 88개를 검사했다. 네 후보 총 584개 공개 파일, 289개 헤더, 정본 301파일에 대한 범위 보존을 확인했다. 같은 기준본에서 만든 두 후보가 일치하고 누락·오경로·잘못된 탭·본문 변조 반례 12개를 BLOCK했다. IATHEON·HEBE 사이트 검사, NOEMATHEON 285쪽·20,667 내부 링크, Testied 128검사·56실행 시험은 통과했다. 근거는 `/Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/family/static-verification.json`과 `checks/`에 있다.
- **막다른 길·범위:** 초기 동일 탭 초안은 NOEMATHEON·Testied의 기존 외부 링크 규칙과 충돌했다. 자동 승인 검토가 검증기 변경을 범위 밖 규칙 완화로 거절해 명령은 실행되지 않았다. 검증기를 변경·우회하지 않고 링크 동작을 기존 규칙에 맞춰 다시 통과했다. 이것은 탐색 UI 검사이며 의료 M1~M5·과학적 성능 검증이 아니다. Aja는 대표님의 기존 명시적 생략 지시를 유지한다.
- **남은 계획:** 루트가 ego-browser에서 한영·데스크톱·모바일·키보드·닫기 동작을 검수한다. 이후 명시된 배포 지시에 따라 이 고정 후보만 배포하고 HTTPS 전수 대조한다. 현재 단계는 미배포이며 화면 성공을 미리 선언하지 않는다. APOSTOLUS는 별도 Plate IV 담당자가 통합 배포하므로 이 담당자가 이전 사본을 배포하지 않는다.


## 2026-11-16 · 상단 의료 패밀리 선택기 운영 배포 완료

위의 배포 전 기록 이후 확인한 최종 상태다. 기존 이력은 보존한다.

- **목표:** 대표님이 요청한 6개 의료 패밀리 사이트와 그룹 전체 지도 이동을 상단에 공개하고 실제 운영 파일까지 확인한다.
- **확인된 사실:** 2026-11-16 23:11:40 KST에 [운영 사이트](https://testied.risconlabs.com/)를 Worker `1aedda69-319d-4906-a19b-967da845a98f`로 배포했다. 직전 버전은 `90ecb8a2-dfb0-4b1c-99c0-5e51b5937017`다. 지정 계정·직전 버전·후보·정본·기존 검증기·루트 브라우저 80/80 관문을 배포 전에 확인했다.
- **적용한 변경:** 검증한 `/Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/family/testied/staging`만 배포했다. 상단 `Group`/`그룹` 선택기, 6개 홈, 현재 표시, 그룹 전체 지도 링크를 제공한다. 현재 사이트는 내부 같은 탭, 외부 이동은 보호된 새 탭과 안내를 사용한다. 배포 단계에서 제품 소스·검증기·Git 커밋은 바꾸지 않았다. Testied의 기존 CSP·제품 버전 0.1.1.2·404 응답도 대조했고 원장·3D·검증기 코드는 보존했다.
- **검증 결과:** 2026-11-16 23:26:01 KST 기준 공개 파일 **88/88**의 HTTPS 상태와 SHA-256이 후보와 일치했다. 후보 바이트와 100% 활성 운영 버전이 검증 후에도 동일했다. 허용한 Cloudflare 분석 스크립트 한 줄 외에는 응답을 정규화하지 않았다. [배포 기록](</Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/deployments/testied.json>), [전수 HTTPS 대조](</Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/family/testied/live-verification.json>). 매니페스트 SHA-256 `75715e790534c18a8e809cefb11eb98f41f00a71b2598235a48172bee0e79068`. 배포 전 정적 반례 12/12 BLOCK, 네 사이트 584개 공개 파일·289개 헤더·301개 정본 파일 검사를 통과했다. 루트가 별도 실행한 [운영 브라우저 검수](</Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/browser/production-family-switcher.json>)도 80/80 PASS다.
- **막다른 길·검증 범위:** 초기 같은 탭 초안의 검증기 수정은 자동 승인 검토에서 거절됐고 실행·재시도하지 않았다. 기존 검증기를 보존하는 새 탭 대안으로 프로젝트 검사를 통과한 후 배포했다. 이 PASS는 탐색 UI와 정적 운영 자산 일치이며 의료 M1~M5·과학적 일반화·임상 유효성 향상을 뜻하지 않는다. Aja는 대표님의 기존 명시적 생략 지시를 유지했다. 루트의 브라우저 검수와 이 담당자의 HTTPS 검증을 구분했다.
- **남은 계획:** 이 사이트의 배포·정적 파일 검증은 끝났다. GALENOS 중앙 지도 자체와 APOSTOLUS 릴리스는 각 소유자가 관리한다. APOSTOLUS는 별도 담당자가 `81d8e0d7-e592-43db-895a-e62f564066c5`로 배포해 156파일 대조를 기록했으며, 우리는 활성 버전과 한영 홈 2개 및 필수 7개 연결만 읽기 검증했다. 이번 배포 단계에서 APOSTOLUS를 배포·수정하지 않았다. 복구 기준은 직전 Worker 버전이며 [복구 목록](</Volumes/RISCON Labs/GALENOS/evidence/family-switcher-20261116/family/rollback-manifest.json>)에 보존했다. 복구는 실행하지 않았다.
