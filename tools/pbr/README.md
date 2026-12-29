# 3D 작업대의 스캔 질감과 렌더러

첫 화면(`/`, `/ko/`, 엣지 언어 5종)의 3D 작업대가 쓰는 파일을 만듭니다. 이 폴더는 배포되지 않습니다.

| 만드는 것 | 위치 |
|---|---|
| 압축 질감 13개, 고정 부품 GLB, 목록 | `public/assets/pbr/` |
| KTX2 해독기 | `public/assets/pbr/basis/` |
| 렌더러 묶음 | `public/scripts/bench-stage.js` |

화면 제어(`public/scripts/bench3d.js`)와 받기 정책(`public/scripts/bench-policy.js`)은 빌드하지 않고 바로 고칩니다.

## 명령

| 명령 | 하는 일 |
|---|---|
| `npm ci` | 도구 설치 |
| `node fetch-cc0.mjs` | CC0 원본을 `pbr-source/cc0/`에 내려받기 |
| `npm run pack` | 원본을 1K KTX2로 묶고 `manifest.json` 갱신 |
| `node hardware.mjs` | 고정 부품 GLB(Meshopt)를 만들고 크기와 해시를 `manifest.json`에 기록 |
| `npm run build` | 렌더러 묶음과 해독기 생성 |
| `npm run guard` | 원본이 git이나 배포에 섞이지 않는지, 목록의 바이트와 해시가 파일과 같은지 검사 |

## Fab / Megascans 질감으로 바꾸기

1. Fab에서 받은 이미지(Albedo, Normal, Roughness 또는 Gloss, AO, Metalness)를 이름 그대로 `pbr-source/fab/<glaze|brass|steel|slate>/`에 넣습니다.
2. `cd tools/pbr && npm run pack -- <슬롯> && npm run build && npm run guard`를 실행합니다.
3. 로컬에서 화면을 확인합니다. 폴더를 비우고 다시 실행하면 CC0 스캔으로 돌아갑니다.

Fab 압축본(`public/assets/pbr/fab/`)은 `.gitignore`와 `public/.assetsignore`로 커밋과 배포를 막아 두었습니다. 이 상태로 배포하면 질감이 404가 되므로 `tests/bench-scans.test.mjs`가 먼저 실패합니다. 배포하려면 라이선스를 확인하고 `public/.assetsignore`의 `assets/pbr/fab/` 줄과 두 검사의 해당 항목을 함께 고칩니다.

파일 이름으로 맵 종류를 알아냅니다. 법선맵이 DirectX 방식이면 초록 채널을 뒤집습니다. 이름에 방식이 없으면 요철을 계산해 판별합니다. 무늬 크기와 색은 `slots.json`의 `look`(Fab 전용 값은 `fab.look`)에서 고치고 `node pack.mjs --look`으로 반영합니다.

## 언제 스캔을 받나

첫 화면은 늘 질감 없는 3D입니다. 고정 부품도 코드로 만들어 그리므로 이때는 KTX2와 GLB를 받지 않습니다.

| 기기와 연결 | 스캔 |
|---|---|
| 데스크톱 | 늘 뒤에서 받고 바꿔 그림(데이터 절약 설정도 보지 않음) |
| 모바일, `connection.type`이 `wifi`나 `ethernet`이고 `saveData`가 꺼짐 | 뒤에서 받고 바꿔 그림 |
| 모바일, 그 밖의 연결이거나 `saveData`가 켜짐 | 버튼을 누를 때 |
| 모바일, `connection.type`을 알 수 없음(iOS 등) | 버튼을 누를 때 |

저절로 받을 때는 첫 화면이 뜨고 두 프레임이 지난 뒤 120 ms를 더 쉽니다. 버튼을 누르면 쉬지 않고 바로 시작합니다. 파일은 한 번에 하나씩, 목록의 슬롯 순서(도자기 유약, 황동, 강철, 슬레이트)로 받아 풀고 그래픽 메모리에 올립니다. 그다음이 스튜디오 환경맵, 마지막이 GLB입니다. 파일 사이마다 화면을 한 프레임씩 그립니다(`src/frame.js`).

질감 없는 화면의 조명은 코드로 계산한 64×32 파노라마입니다(`src/room.js`).

버튼의 용량은 `manifest.json`에 적힌 모든 KTX2와 GLB의 바이트를 더해 0.1 MB 단위로 올림한 값입니다(1 MB = 1,048,576바이트). KTX2 해독기와 스크립트는 들어가지 않습니다.

확인용 주소 값: `?mode=flat`(버튼을 누를 때까지 질감 없음), `?renderer=webgpu|webgl2|none`.
