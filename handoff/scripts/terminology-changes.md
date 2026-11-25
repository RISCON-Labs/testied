# Testied copy pass: clinical register (2026-11-10)

Every row was applied by an exact-match replacement that asserted the expected occurrence count. No id/class/data-*/href/JSON key/number changed. Rows marked ×N replaced N identical occurrences.

## public/ko/index.html — 149 edits, 155 string occurrences

| Section | Before | After |
|---|---|---|
| head | content="Testied는 낙상·신체보호대·분만 사건의 기록을 일어난 순간 봉인해, 나중에 누구나 기록이 바뀌지 않았음을 확인할 수 있게 합니다." | content="Testied는 낙상·신체보호대·분만 관련 의무기록을 발생 즉시 봉인해, 사후에도 기록이 변경되지 않았음을 누구나 검증할 수 있게 합니다." |
| head | 낙상·신체보호대·분만 기록을 봉인·서명하고 독립 기관의 시점확인을 받습니다. 브라우저에서 직접 고쳐 보세요. | 낙상·신체보호대·분만 관련 의무기록을 봉인·서명하고 독립 기관의 시점확인을 받습니다. 브라우저에서 직접 위변조를 시험해 보세요. |
| nav (×2) | <a href="#scope">기록하는 것</a> | <a href="#scope">봉인 범위</a> |
| hero | Testied는 낙상·신체보호대·분만을 둘러싼 일을 일어난 순간 봉인합니다. 서명 키는 병원 시스템 밖에 두고, 시각은 독립 기관이 확인합니다. 몇 년이 지나도 누구나 기록을 검증할 수 있고, 누구도 몰래 고칠 수 없습니다. | Testied는 낙상·신체보호대·분만 관련 의무기록을 발생 즉시 봉인합니다. 서명 키는 병원 시스템 밖에 두고, 시각은 독립 시점확인 기관이 확인합니다. 수년이 지나도 누구나 기록을 검증할 수 있고, 누구도 몰래 수정할 수 없습니다. |
| hero | >봉인된 기록 고쳐 보기< | >봉인된 기록 수정해 보기< |
| hero | 이 페이지의 사건은 합성 데이터입니다. 해시·서명·FreeTSA 시점확인은 모두 진짜입니다. 이 브라우저가 모든 해시와 서명, 그리고 각 시점확인이 그 기록을 가리키는지를 다시 확인합니다. 시점확인 기관의 서명 자체는 페이지 끝에 적은 방법으로 따로 확인합니다. | 이 페이지의 사건은 합성 데이터이며, 해시·서명·FreeTSA 시점확인은 모두 실제 값입니다. 이 브라우저가 모든 해시와 서명, 그리고 각 시점확인이 해당 기록을 가리키는지를 재검증합니다. 시점확인 기관의 서명 자체는 페이지 끝의 절차로 별도 검증합니다. |
| hero | 밤의 빈 1인 병실을 생성한 이미지. 협탁 위에 스탠드가 켜져 있다. | 야간의 빈 1인실을 생성한 이미지. 침상 옆 협탁 위에 스탠드가 켜져 있다. |
| hero timeline | <span class="what">침상 이탈 감지<small>침상 이탈 레이더가 보낸 그대로</small></span> | <span class="what">침상 이탈 경보<small>레이더 센서 송신값 그대로</small></span> |
| hero timeline | <span class="what">간호사 도착<small>간호사 · 19.4초 후 도착</small></span> | <span class="what">간호사 병상 도착<small>간호사 · 경보 19.4초 후 도착</small></span> |
| hero timeline | <span class="what">신체보호대 결정<small>사용 안 함 · 대체수단 기록</small></span> | <span class="what">신체보호대 사용 여부<small>미사용 · 대체수단 시행 기록</small></span> |
| hero timeline | <span class="what">보호자 통지<small>수신 확인 봉인</small></span> | <span class="what">보호자 통보<small>수신 확인 봉인</small></span> |
| hero | 브라우저에서 해시와 서명을 다시 확인하는 중… | 브라우저에서 해시와 서명을 재검증하는 중… |
| measured | <span>시험 <strong>27개 모두 통과</strong>. 훔친 키로 원장을 다시 서명하는 내부자 공격도 포함합니다.</span> | <span>무결성 시험 <strong>27개 모두 통과</strong>. 탈취한 키로 원장을 재서명하는 내부자 공격도 포함합니다.</span> |
| measured | 독립 기관 시점확인을 받고, 그 기관의 루트 인증서까지 끝까지 검증합니다. | 독립 기관 시점확인을 받고, 해당 기관의 루트 인증서까지 검증합니다. |
| measured | <strong>Ed25519</strong> 서명. 서명 키를 원장 옆에 두면 원장이 실행을 거부합니다. | <strong>Ed25519</strong> 전자서명. 서명 키를 원장과 같은 곳에 두면 원장이 실행을 거부합니다. |
| measured | <strong>신체보호대 기록</strong>은 의료법 시행규칙 제39조의7·별표 7을 따르고, 빠진 항목은 '누락'으로 봉인합니다. | <strong>신체보호대 사용 기록</strong>은 의료법 시행규칙 제39조의7·별표 7의 기재 항목을 따르고, 누락 항목은 '누락'으로 봉인합니다. |
| why | 기록은 그날 밤으로부터 몇 년 뒤에 읽힙니다. | 의무기록은 작성되고 수년 뒤에 검토됩니다. |
| why | 가족이 소송을 걸거나 감사가 들어오면, 묻는 것은 대개 '무슨 일이 있었나'가 아닙니다. 무엇이 언제 기록됐고, 그 뒤로 누가 손댔는지입니다. 법원은 기록의 공백과 시각을 봅니다. | 환자 측이 소송을 제기하거나 감사가 진행되면, 쟁점은 대개 '무슨 일이 있었나'가 아닙니다. 무엇이 언제 기록됐고, 그 뒤 누가 수정했는지입니다. 법원은 기록의 공백과 작성 시각을 봅니다. |
| why | 분만실에 <span class="gap">105분</span> 동안 태아 감시·간호 기록이 없었던 점이 병원에 불리하게 작용했습니다. | 분만실에서 <span class="gap">105분</span> 동안 태아심박동 감시·간호기록이 없었던 점이 병원 측에 불리하게 작용했습니다. |
| why | <p>입원 환자 낙상: <span | <p>입원 환자 낙상사고: <span |
| why | 서맥을 기록한 뒤 <span class="kept">25분</span> 만의 제왕절개를 | 서맥 기록 후 <span class="kept">25분</span> 만에 시행한 제왕절개를 |
| why | Testied가 기록을 완전하게 만들지는 않습니다. 기록에 빠진 것까지 포함해, 기록을 증명할 수 있게 만듭니다. | Testied는 기록을 완전하게 만들지 않습니다. 누락된 부분까지 포함해 기록을 입증할 수 있게 만듭니다. |
| how | 일어난 순간 봉인하고, 병원 밖에서 증명합니다. | 발생 즉시 봉인하고, 병원 밖에서 입증합니다. |
| how | 병실에 이미 있는 시스템에서 사건을 받아 순서대로 봉인합니다. | 병실에 이미 설치된 시스템에서 이벤트를 받아 발생 순서대로 봉인합니다. |
| how | 침상 이탈 레이더, 간호사 호출, 출입 배지, EMR이 사건을 보내는 즉시 받습니다. 업체가 보낸 내용을 그대로 보존합니다. | 침상 이탈 센서(레이더), 너스콜, 출입 배지, EMR이 보내는 이벤트를 즉시 수신합니다. 업체가 보낸 원본을 그대로 보존합니다. |
| how | 기록마다 바로 앞 기록과 해시로 | 기록마다 직전 기록과 해시로 |
| how | 독립된 RFC 3161 기관이 기록의 해시에 서명합니다. 나중에 고친 기록은 시점확인이 늦게 찍히고, 검증에서 드러납니다. | 독립된 RFC 3161 시점확인 기관이 기록의 해시에 서명합니다. 사후에 수정한 기록은 시점확인이 늦게 찍혀 검증에서 드러납니다. |
| how | 서명과 시점확인을 받은 사슬의 끝을 병원 밖 사람에게 넘깁니다. 체크포인트 이전을 고치면 키를 가진 사람이라도 검증에서 걸립니다. | 서명과 시점확인을 받은 사슬의 끝을 병원 밖 제3자에게 전달합니다. 체크포인트 이전 기록을 수정하면 서명 키 보유자라도 검증에서 드러납니다. |
| tamper | 봉인된 기록을 고쳐 보세요. | 봉인된 기록을 수정해 보세요. |
| tamper | 맨 위의 사건 그대로입니다. 해시·서명·시점확인 모두 진짜입니다. 아래에서 무엇이든 바꾸면, 감정인이 하듯 브라우저가 사슬 전체를 다시 검증합니다. | 맨 위 사건의 기록 그대로이며, 해시·서명·시점확인 모두 실제 값입니다. 아래에서 어느 항목이든 수정하면, 감정인이 하듯 브라우저가 사슬 전체를 재검증합니다. |
| tamper | <h3>기록 바꾸기</h3> | <h3>기록 수정</h3> |
| tamper | >간호사 도착, 경보 후 몇 초</label> | >경보 후 간호사 병상 도착 시간</label> |
| tamper | 2번 기록. 대응이 더 빨랐던 것처럼 바꿔 보세요. | 2번 기록. 대응이 더 빨랐던 것처럼 수정해 보세요. |
| tamper | id="label-restraint">신체보호대 결정</span> | id="label-restraint">신체보호대 사용 여부</span> |
| tamper | 3번 기록. 결정 내용을 바꿔 보세요. | 3번 기록. 사용 여부를 바꿔 보세요. |
| tamper |  신체보호대를 사용했다</label> |  신체보호대를 사용함</label> |
| tamper | >보호자에게 보낸 메시지</label> | >보호자 통보 메시지</label> |
| tamper | 4번 기록. 가족에게 알린 내용을 바꿔 보세요. | 4번 기록. 보호자에게 통보한 내용을 수정해 보세요. |
| tamper | >키 없이 해시 다시 계산< | >키 없이 해시 재계산< |
| tamper | >진짜 키로 다시 쓰기< | >실제 키로 재작성< |
| tamper | >원래대로 되돌리기< | >원본으로 복원< |
| tamper | <h3>브라우저가 확인한 것</h3> | <h3>브라우저 검증 결과</h3> |
| tamper | <th scope="col">앞 기록 연결</th> | <th scope="col">직전 기록 연결</th> |
| tamper | 이 브라우저가 모든 해시·연결·Ed25519 서명과, 각 FreeTSA 토큰이 그 기록을 가리키는지, 언제 발급됐는지를 확인합니다. 토큰에 대한 기관 자체의 서명은 OpenSSL로 확인합니다. 토큰을 내려받아 페이지 끝의 방법대로 확인해 보세요. | 이 브라우저는 모든 해시·연결·Ed25519 서명과, 각 FreeTSA 토큰이 해당 기록을 가리키는지, 언제 발급됐는지를 검증합니다. 토큰에 대한 기관 자체의 서명은 OpenSSL로 검증합니다. 토큰을 내려받아 페이지 끝의 절차대로 확인하세요. |
| scope | 병실에 이미 있는 시스템에서, 일어난 순서대로. | 병실에 이미 설치된 시스템에서, 발생 순서대로. |
| scope | <span>센서 사건, 업체가 보낸 그대로</span> | <span>센서 이벤트, 업체가 보낸 원본 그대로</span> |
| scope | <span>직원 도착, 그 증명 수단, 한 조치<small>배지 인식과 간호사 호출 해제는 증거로, 손으로 입력한 시각은 '입력값'으로 표시합니다.</small></span> | <span>근무자 병상 도착, 확인 수단, 시행 조치<small>배지 인식과 너스콜 해제는 증거로, 수기 입력 시각은 '입력값'으로 표시합니다.</small></span> |
| scope | <span>신체보호대 처방·동의·관찰·해제, 별표 7 항목별로<small> | <span>신체보호대 사용 처방·동의·관찰·해제, 별표 7 기재 항목별로<small> |
| scope + pricing (×2) | <span>보호자 통지와 수신 확인</span> | <span>보호자 통보와 수신 확인</span> |
| scope | <span>근무 교대와 당시 근무자</span> | <span>근무 인수인계와 당시 근무자</span> |
| scope | <h3>절대 하지 않는 것</h3> | <h3>Testied가 하지 않는 것</h3> |
| scope | 그래야 기록이 중립으로 남고, 법원이 믿습니다. | 그래야 기록이 중립성을 유지하고, 법정에서 신뢰받습니다. |
| scope | <span>임상 경보나 진료 조언</span> | <span>임상 경보나 진료 권고</span> |
| scope | <span>빠진 항목을 기본값으로 채우기<small>빈칸은 빈칸으로 남고, 빈칸 그대로 봉인됩니다.</small></span> | <span>누락 항목을 기본값으로 채우기<small>빈칸은 채우지 않고 빈칸 그대로 봉인합니다.</small></span> |
| scope | <span>자기 시계·키·저장소를 믿기<small>시각·키·체크포인트는 원장 밖에서 옵니다.</small></span> | <span>자체 시계·키·저장소를 신뢰하기<small>시각·키·체크포인트는 원장 외부에서 받습니다.</small></span> |
| delivery | 분만 한 건을, 1분 단위로 봉인했습니다. | 분만 1건을 1분 단위로 봉인했습니다. |
| delivery | 2026년 11월 9일, 합성 응급 제왕절개 한 건을 실제 분만 모듈로 일어나는 대로 봉인했습니다. 34분 동안 27건이며, 모든 기록에 FreeTSA 시점확인이 붙어 있습니다. 여기서 브라우저가 27건을 모두 다시 검증합니다. 2027년 5월 27일부터 한국은 분만을 포함한 고위험 필수의료 사고에서, 병원이 요구되는 감시와 설명을 다했다면 기소를 제한합니다. 둘 다 기록으로 보여야 합니다. | 2026년 11월 9일, 합성 응급 제왕절개 1건을 실제 분만 모듈로 실시간 봉인했습니다. 34분 동안 27건이며, 모든 기록에 FreeTSA 시점확인이 붙어 있습니다. 이 브라우저가 27건을 모두 재검증합니다. 2027년 5월 27일부터 한국은 분만을 포함한 고위험 필수의료 사고에서, 의료기관이 요구되는 감시와 설명의무를 다했다면 기소를 제한합니다. 두 가지 모두 기록으로 입증해야 합니다. |
| delivery | 밤의 빈 분만실을 생성한 이미지. 분만 침대 옆에 태아 감시 장치 카트가 있다. | 야간의 빈 분만실을 생성한 이미지. 분만대 옆에 태아감시장치(CTG) 카트가 있다. |
| delivery | 봉인된 기록만으로 그렸습니다. 빠진 측정값은 선을 끊고, 채워 넣지 않습니다. | 봉인된 기록만으로 그렸습니다. 결측값은 선을 끊어 표시하고 보간하지 않습니다. |
| delivery | <h4>결정에서 분만까지</h4> | <h4>결정–분만 간격</h4> |
| delivery | <h4>감시 공백</h4> | <h4>태아감시 공백</h4> |
| delivery | <strong>직접 해 보세요:</strong> 나중에 쓴 메모처럼 결정 시각을 5분 앞당겨 봅니다. 봉인된 해시가 맞지 않게 되고, 결정에서 분만까지 걸린 시간도 더는 믿을 수 없게 됩니다. | <strong>직접 시험해 보세요:</strong> 사후 기재한 기록처럼 결정 시각을 5분 앞당겨 봅니다. 봉인된 해시가 일치하지 않게 되고, 결정–분만 간격(DDI)도 더는 신뢰할 수 없게 됩니다. |
| delivery | disabled>되돌리기</button> | disabled>복원</button> |
| delivery | <summary>마취 심도 뇌파 출력, 장치가 보낸 그대로 (9건)</summary> | <summary>마취 심도(BIS) 뇌파 출력, 장비 송신값 그대로 (9건)</summary> |
| delivery | 의사소통용 BCI의 출력도 같은 길로 들어옵니다. 장치가 보낸 그대로 봉인하며, Testied가 해독하지 않습니다. | 의사소통용 BCI 출력도 같은 경로로 수신합니다. 장비가 보낸 그대로 봉인하며, Testied는 해독하지 않습니다. |
| delivery | <th scope="col">보낸 그대로의 출력</th> | <th scope="col">장비 송신값</th> |
| rooms | 요양병원 다인실의 밤, 손목 신체보호대를 쓴 보호실, 그리고 위 제왕절개가 끝난 수술실입니다. 기록은 모두 같은 코드와 키로 일어나는 순간 봉인했습니다. 여기서 브라우저가 다시 검증하고, 각 공간의 핀이 그 결과를 보여 줍니다. | 야간의 요양병원 다인실, 손목 신체보호대를 적용한 관찰실, 그리고 위 제왕절개를 마친 수술실입니다. 모든 기록은 같은 코드와 키로 발생 즉시 봉인했습니다. 이 브라우저가 재검증하고, 각 공간의 핀이 그 결과를 표시합니다. |
| rooms | 밤의 요양병원 다인실을 생성한 이미지. 커튼으로 나뉜 병상 여러 개가 보인다. | 야간의 요양병원 다인실을 생성한 이미지. 커튼으로 구분된 병상 여러 개가 보인다. |
| rooms | 야간 인계, 침상 이탈, 간병인 38초·간호사 1분 42초 도착, 그리고 보호자 통지. | 야간 인수인계, 침상 이탈 경보, 간병인 38초·간호사 1분 42초 만에 병상 도착, 보호자 통보. |
| rooms | id="rooms-restraint-title">보호실 OBS-1</h3> | id="rooms-restraint-title">관찰실 OBS-1</h3> |
| rooms | 밤의 작은 보호실을 생성한 이미지. | 야간의 작은 관찰실을 생성한 이미지. |
| rooms | data-open-room="restraint">보호실 안으로 들어가 보기 | data-open-room="restraint">관찰실 안으로 들어가 보기 |
| rooms | <figcaption>합성 보호실 · World Labs로 생성</figcaption> | <figcaption>합성 관찰실 · World Labs로 생성</figcaption> |
| rooms | 별표 7 항목을 모두 갖춘 지시, 보호자 동의, 15분마다 관찰, 해제, 그리고 보호자 통지. | 별표 7 기재 항목을 모두 갖춘 사용 처방, 보호자 동의, 15분 간격 관찰, 해제, 보호자 통보. |
| rooms | 장치가 보낸 그대로의 마취 심도 뇌파 출력, 결정 12.8분 뒤의 분만. | 장비 송신값 그대로의 마취 심도 뇌파 출력, 결정–분만 간격 12.8분. |
| status | 고객·인증·임상 성과는 아직 없어서 적지 않았습니다. | 고객·인증·임상 성과는 아직 없으므로 기재하지 않았습니다. |
| status | 외부 수정, 내부자 재서명, 늦은 재봉인, 체크포인트 이후 재작성, 삭제, 위조 체크포인트, 동시 쓰기, 시점확인 장애. | 외부 수정, 내부자 재서명, 지연 재봉인, 체크포인트 이후 재작성, 삭제, 체크포인트 위조, 동시 쓰기, 시점확인 장애. |
| status | FreeTSA 토큰을 그 기관 루트 인증서로 검증 | FreeTSA 토큰을 해당 기관 루트 인증서로 검증 |
| status | 머클 트리로 1분치 사건에 시점확인 하나. 수천 병상 규모 병원용 | 머클 트리로 1분 단위 이벤트에 시점확인 1건. 수천 병상 규모 의료기관용 |
| status | <tr><td>분만실 기록</td> | <tr><td>분만기록</td> |
| status | 브라우저에서 다시 검증<small>태아 감시, 봉인된 감시 공백, 결정, 동의, 보낸 그대로의 마취 뇌파 출력, 분만. 아직 병원 장비와 연결하지는 않았습니다.</small> | 브라우저에서 재검증<small>태아심박동 감시(CTG), 봉인된 감시 공백, 제왕절개 결정, 동의, 장비 송신값 그대로의 마취 심도 뇌파, 분만. 아직 병원 장비와 연동하지 않았습니다.</small> |
| status | <td>EMR, 간호사 호출, 침상 이탈 센서 업체</td> | <td>EMR, 너스콜, 침상 이탈 센서 업체</td> |
| status | 국내 분만 병원·요양병원 시범 운영 | 국내 분만 의료기관·요양병원 시범 운영 |
| status | <tr><td>가려는 곳</td> | <tr><td>지향점</td> |
| status | 세계 최대 규모 병원에 공급<small>아직 이루지 않았습니다. 일을 이 기준에 견주려고 적어 둡니다.</small> | 세계 최대 규모 의료기관에 공급<small>아직 달성하지 않았습니다. 작업을 이 기준에 비추어 평가하려고 적어 둡니다.</small> |
| pricing | 병상당, 분만실당으로 받습니다. | 병상 단위, 분만실 단위로 과금합니다. |
| pricing | <span>침상 이탈·간호사 호출·배지·EMR 사건을 받은 그대로 봉인</span> | <span>침상 이탈·너스콜·배지·EMR 이벤트를 수신 원본 그대로 봉인</span> |
| pricing | <span>신체보호대 처방·동의·관찰·해제, 별표 7 항목별</span> | <span>신체보호대 사용 처방·동의·관찰·해제, 별표 7 항목별</span> |
| pricing | <span>병원 밖에 넘기는 체크포인트</span> | <span>병원 외부 제3자에게 전달하는 체크포인트</span> |
| pricing | <span>소송·감사용 기록 묶음, 10년간 검증 가능</span> | <span>의료분쟁·감사 대응 기록 묶음, 10년간 검증 가능</span> |
| pricing | <p class="plan-for">진통·분만·제왕절개실</p> | <p class="plan-for">분만실(LDR)·제왕절개 수술실</p> |
| pricing | <span>태아 감시 기록을 기록되는 대로 봉인</span> | <span>태아심박동 감시(CTG) 기록을 실시간 봉인</span> |
| pricing | <span>감시가 끊긴 구간을 별도 기록으로 봉인</span> | <span>태아감시 공백 구간을 별도 기록으로 봉인</span> |
| pricing | <span>결정에서 분만까지 시각, 그 시각을 아는 시스템에서</span> | <span>결정–분만 간격(DDI), 시각을 기록한 시스템에서 직접</span> |
| pricing | <span>설명과 동의, 빠진 항목은 누락으로 봉인</span> | <span>설명·동의 기록, 누락 항목은 누락으로 봉인</span> |
| pricing | <span>뇌파·BCI 기기 출력을 기기가 보낸 그대로 봉인</span> | <span>뇌파·BCI 장비 출력을 장비 송신값 그대로 봉인</span> |
| pricing | <span>병원 EMR·간호사 호출·센서 업체 연동</span> | <span>병원 EMR·너스콜·센서 업체 연동</span> |
| about | 텍스트에서 생성한 그림입니다. | 텍스트에서 생성한 이미지입니다. |
| about | <h3>누구를 위한 것인가</h3> | <h3>도입 대상</h3> |
| about | 환자안전·QI 책임자, 병원 법무, 산과 책임자. 기록을 만드는 간호사에게 클릭 한 번 더 시키지 않으면서, 몇 년 뒤에도 버티는 기록이 필요한 분들입니다. | 환자안전·QI 책임자, 간호부장, 의무기록·법무·위험관리 담당자, 산과 책임자. 기록을 작성하는 간호사에게 클릭 한 번도 더하지 않으면서, 수년 뒤에도 입증력을 유지하는 기록이 필요한 분들입니다. |
| close | 샘플을 내려받아 직접 확인해 보세요. | 샘플을 내려받아 직접 검증해 보세요. |
| close | 샘플을 다시 검증하는 데 필요한 것은 파일 하나에 다 들어 있습니다. | 샘플 재검증에 필요한 것은 모두 파일 하나에 들어 있습니다. |
| close | 브라우저 검증은 이 사이트의 코드로 돌아갑니다. 그 코드 없이 확인하려면, 먼저 읽어 볼 수 있는 150줄짜리 스크립트를 쓰거나 | 브라우저 검증은 이 사이트의 코드로 실행됩니다. 그 코드 없이 검증하려면, 미리 읽어 볼 수 있는 150줄 스크립트를 쓰거나 |
| json tw-strings | "T1_SENSOR_EVENT": "침상 이탈 감지", | "T1_SENSOR_EVENT": "침상 이탈 경보", |
| json tw-strings | "T2_STAFF_RESPONSE": "간호사 도착", | "T2_STAFF_RESPONSE": "간호사 병상 도착", |
| json tw-strings | "T3_RESTRAINT_DECISION": "신체보호대 결정", | "T3_RESTRAINT_DECISION": "신체보호대 사용 여부", |
| json tw-strings | "T4_GUARDIAN_NOTIFICATION": "보호자 통지" | "T4_GUARDIAN_NOTIFICATION": "보호자 통보" |
| json tw-strings | "T1_SENSOR_EVENT": "침상 이탈 레이더가 보낸 그대로", | "T1_SENSOR_EVENT": "레이더 센서 송신값 그대로", |
| json tw-strings | "T2_STAFF_RESPONSE": "간호사 · {s}초 후 도착", | "T2_STAFF_RESPONSE": "간호사 · 경보 {s}초 후 도착", |
| json tw-strings | "restraintNotUsed": "사용 안 함 · 대체수단 기록", | "restraintNotUsed": "미사용 · 대체수단 시행 기록", |
| json tw/ob/rooms statusWarn (×3) | "statusWarn": "일부만 확인" | "statusWarn": "일부만 검증" |
| json tw-strings | "footOk": "브라우저에서 확인: 해시 | "footOk": "브라우저 검증: 해시 |
| json tw-strings | 아래 위변조 시험에서 되돌려 보세요. | 아래 위변조 시험에서 원본으로 복원하세요. |
| json tw-strings | "{seq}번 기록({what})이 봉인 뒤에 바뀌었습니다. 내용이 해시와 맞지 않고, 시점확인은 여전히 원래 기록을 가리킵니다." | "{seq}번 기록({what})이 봉인 후 변경됐습니다. 내용이 해시와 일치하지 않고, 시점확인은 여전히 원본 기록을 가리킵니다." |
| json tw-strings | "서명 키 없이 해시를 다시 계산했습니다. 서명이 맞지 않고, 시점확인은 여전히 원래 기록을 가리키며, 이미 보호자에게 넘긴 체크포인트와도 어긋납니다." | "서명 키 없이 해시를 재계산했습니다. 서명이 일치하지 않고, 시점확인은 여전히 원본 기록을 가리키며, 이미 보호자에게 전달된 체크포인트와도 어긋납니다." |
| json tw-strings | "notChecked": "확인 안 함", | "notChecked": "미검증", |
| json tw-strings | "whyLink": "앞 기록과 이어지지 않습니다.", | "whyLink": "직전 기록과 연결되지 않습니다.", |
| json tw-strings | "whySig": "서명이 이 내용과 맞지 않습니다.", | "whySig": "서명이 이 내용과 일치하지 않습니다.", |
| json tw-strings | "whyKey": "모르는 키로 서명했습니다.", | "whyKey": "알 수 없는 키로 서명됐습니다.", |
| json tw-strings | "whyCpSig": "체크포인트 서명이 맞지 않습니다.", | "whyCpSig": "체크포인트 서명이 유효하지 않습니다.", |
| json tw-strings | "cpHanded": "병원 밖에 전달됨", | "cpHanded": "병원 외부에 전달됨", |
| json tw-strings | "진짜 서명 키를 가진 사람이 2번 기록을 고치고 모두 다시 서명했습니다. 해시·연결·서명은 모두 통과합니다. 그래도 드러납니다. 새 시점확인은 기록이 쓰였다는 시각보다 {m}분 늦게 발급됐고, 그날 밤 밖으로 넘긴 체크포인트와 맞지 않습니다." | "실제 서명 키 보유자가 2번 기록을 수정하고 전체를 재서명했습니다. 해시·연결·서명은 모두 통과합니다. 그래도 드러납니다. 새 시점확인은 기록상 작성 시각보다 {m}분 늦게 발급됐고, 당일 야간 외부에 전달한 체크포인트와 일치하지 않습니다." |
| json tw-strings | "whyTokenLate": "기록 {m}분 뒤에 찍혔습니다.", | "whyTokenLate": "작성 {m}분 후에 발급됐습니다.", |
| json tw-strings | "keyMismatch": "이 페이지의 공개키가 지문과 맞지 않습니다.", | "keyMismatch": "이 페이지의 공개키가 지문과 일치하지 않습니다.", |
| json tw-strings | "keyholderLoading": "다시 쓴 원장을 불러오는 중…" | "keyholderLoading": "재작성된 원장을 불러오는 중…" |
| json ob-strings | "chartTitle": "봉인된 태아 심박, 자궁 수축, 마취 뇌파 출력", | "chartTitle": "봉인된 태아심박동, 자궁수축, 마취 심도 뇌파 출력", |
| json ob-strings | 1분 단위 CTG 기록 14건의 태아 심박과 자궁 수축, 별도 기록으로 봉인된 감시 공백, 제왕절개 결정, 동의, 수술실 뇌파 장치가 보낸 출력, 분만. | 1분 단위 CTG 기록 14건의 태아심박동과 자궁수축, 별도 기록으로 봉인된 감시 공백, 제왕절개 결정, 동의, 수술실 마취 심도 뇌파 장비의 송신값, 분만. |
| json ob-strings | "trackFhr": "태아 심박 (bpm)", | "trackFhr": "태아심박동 (bpm)", |
| json ob-strings | "trackUc": "자궁 수축 (mmHg)", | "trackUc": "자궁수축 (mmHg)", |
| json ob-strings | "trackEeg": "마취 뇌파 출력, 보낸 그대로 (OR-1)", | "trackEeg": "마취 심도 뇌파, 송신값 그대로 (OR-1)", |
| json ob-strings | "gapLabel": "감시 없음 · {m}분", | "gapLabel": "감시 공백 · {m}분", |
| json ob-strings | 분만 시각({b})에서 브라우저가 다시 계산했습니다. 분만 기록에 함께 봉인된 값과 같습니다. | 분만 시각({b})으로 브라우저가 재계산했습니다. 분만기록에 함께 봉인된 값과 일치합니다. |
| json ob-strings | "ddiDiffers": "분만 기록에 봉인된 {m}분과 다릅니다.", | "ddiDiffers": "분만기록에 봉인된 {m}분과 일치하지 않습니다.", |
| json ob-strings | "ddiBroken": "이 숫자의 근거 기록이 검증에 실패해, 이 숫자는 믿을 수 없습니다.", | "ddiBroken": "이 값의 근거 기록이 검증에 실패해, 이 값은 신뢰할 수 없습니다.", |
| json ob-strings | "gapDetail": "{a}부터 {b}까지 기록이 없습니다. 별도 기록으로 봉인되어 나중에 채워 넣을 수 없습니다.", | "gapDetail": "{a}부터 {b}까지 태아감시 기록이 없습니다. 별도 기록으로 봉인되어 사후에 채워 넣을 수 없습니다.", |
| json ob-strings | "consentDetail": "설명: {who}, {n}개 항목. 동의서 해시 {hash}….", | "consentDetail": "설명자: {who}, 설명 항목 {n}개. 동의서 해시 {hash}….", |
| json ob-strings | "consentGapsNone": "빠진 항목 없음.", | "consentGapsNone": "누락 항목 없음.", |
| json ob-strings | "consentGapsSome": "빠진 항목: {list}.", | "consentGapsSome": "누락 항목: {list}.", |
| json ob-strings | "eegDevice": "{vendor}. 장치가 보낸 값 그대로이며, Testied는 읽지 않습니다.", | "eegDevice": "{vendor}. 장비가 보낸 값 그대로이며, Testied는 해석하지 않습니다.", |
| room dialog | <span class="room-offroom-title">공간 밖:</span> | <span class="room-offroom-title">공간 밖 기록:</span> |
| json room-config | "help": "병실 안을 걸어 다니고, 표시를 누르면 그 자리로 갑니다. 표시마다 봉인된 기록이 일어난 자리입니다. 위변조 시험에서 기록을 고치면 여기서 그 표시가 빨갛게 바뀝니다.", | "help": "병실 안을 이동하며 핀을 누르면 그 위치로 갑니다. 핀마다 봉인된 기록이 발생한 위치입니다. 위변조 시험에서 기록을 수정하면 이 공간의 해당 핀이 빨간색으로 바뀝니다.", |
| json room-config offRoom (×3) | "label": "보호자 통지" | "label": "보호자 통보" |
| json room-config | "help": "분만실 안을 걸어 다니고, 표시를 누르면 그 자리로 갑니다. 표시마다 봉인된 분만 기록이 일어난 자리입니다. 분만 시연에서 결정 시각을 앞당기면 여기서 그 표시가 빨갛게 바뀝니다.", | "help": "분만실 안을 이동하며 핀을 누르면 그 위치로 갑니다. 핀마다 봉인된 분만기록이 발생한 위치입니다. 분만 시연에서 결정 시각을 앞당기면 이 공간의 해당 핀이 빨간색으로 바뀝니다.", |
| json room-config | "help": "공간 안을 걸으며 핀을 누르면 그 자리로 갑니다. 핀마다 봉인된 기록이 일어난 곳입니다.", | "help": "공간 안을 이동하며 핀을 누르면 그 위치로 갑니다. 핀마다 봉인된 기록이 발생한 위치입니다.", |
| json room-config | "title": "보호실 OBS-1, 3D", | "title": "관찰실 OBS-1, 3D", |
| json room-config | "help": "공간 안을 걸으며 핀을 누르면 그 자리로 갑니다. 핀마다 봉인된 신체보호대 기록이 일어난 곳입니다.", | "help": "공간 안을 이동하며 핀을 누르면 그 위치로 갑니다. 핀마다 봉인된 신체보호대 사용 기록이 발생한 위치입니다.", |
| json room-config | "help": "공간 안을 걸으며 핀을 누르면 그 자리로 갑니다. 핀마다 봉인된 분만 기록이 일어난 곳입니다. 분만 시연에서 결정 시각을 앞당기면 분만실의 핀이 빨갛게 바뀝니다.", | "help": "공간 안을 이동하며 핀을 누르면 그 위치로 갑니다. 핀마다 봉인된 분만기록이 발생한 위치입니다. 분만 시연에서 결정 시각을 앞당기면 분만실의 핀이 빨간색으로 바뀝니다.", |
| json room-config | "label": "태아 감시, LDR-2" | "label": "태아심박동 감시, LDR-2" |
| json room-config | "label": "결정과 동의, LDR-2" | "label": "제왕절개 결정·동의, LDR-2" |

## public/index.html — 63 edits, 64 string occurrences

| Section | Before | After |
|---|---|---|
| head | <title>Testied — sealed evidence for hospital care records</title> | <title>Testied — sealed evidence ledger for medical records</title> |
| head | content="Testied seals what happens around a fall, a restraint or a delivery the moment it happens, so anyone can later prove the record was never changed." | content="Testied seals the medical records of a fall, a restraint or a delivery as they are made, so anyone can later prove the record was never altered." |
| head | content="Testied — prove your care records were never changed" | content="Testied — prove your medical records were never altered" |
| head | records of falls, restraints and deliveries. Try altering | records of falls, restraint use and deliveries. Try altering |
| nav (×2) | <a href="#scope">What it records</a> | <a href="#scope">What it seals</a> |
| hero | >Prove your care records were never changed.</h1> | >Prove your medical records were never altered.</h1> |
| hero | Testied seals what happens around a fall, a restraint or a delivery the moment it happens, with a signature kept outside your systems and a time stamp from an independent authority. Years later, anyone can check the record, and nobody can quietly rewrite it. | Testied seals the medical record of a fall, a restraint or a delivery as each entry is made, with a signing key kept outside your hospital systems and a time stamp from an independent authority. Years later, anyone can verify the record, and nobody can quietly alter it. |
| hero timeline | <span class="what">Bed exit detected<small>From the bed-exit radar, as sent</small></span> | <span class="what">Bed-exit alarm<small>Radar sensor output, as sent</small></span> |
| hero timeline | <small>Registered nurse · arrived after 19.4 s</small> | <small>Registered nurse · 19.4 s after the alarm</small> |
| hero timeline | <small>Not used; alternatives recorded</small> | <small>Not used; alternatives documented</small> |
| hero timeline | <small>Delivery receipt sealed</small> | <small>Message receipt sealed</small> |
| measured | <strong>27 of 27</strong> tests pass, including | <strong>27 of 27</strong> integrity tests pass, including |
| measured | <strong>Restraint records</strong> follow Article 39-7 and Annex 7 of the Enforcement Rule of Korea's Medical Service Act; missing items are sealed as gaps. | <strong>Restraint documentation</strong> follows Article 39-7 and Annex 7 of the Enforcement Rule of Korea's Medical Service Act; missing required items are sealed as gaps. |
| why | The record is read years after the night it was written. | The medical record is examined years after it was written. |
| why | When a family sues or an auditor asks, the question is rarely what happened in general. It is what was recorded, when, and whether anyone touched it since. Courts weigh the gaps and the times. | When a patient's family files a claim or an auditor asks, the question is rarely what happened in general. It is what was documented, when, and whether anyone altered it since. Courts weigh the gaps and the times of entry. |
| why | with no fetal monitoring or nursing entries in the delivery room | with no fetal heart rate monitoring or nursing documentation in the delivery room |
| why | <p>A patient's fall in hospital: <span class="gap">KRW 282 million</span>, with the hospital held 60% responsible. | <p>An inpatient fall: <span class="gap">KRW 282 million</span>, with the hospital held 60% liable. |
| why | <p>A caesarean <span class="kept">25 minutes</span> | <p>A caesarean performed <span class="kept">25 minutes</span> |
| how | Proven from outside the building. | Proven from outside the hospital. |
| how | Testied makes no sensors and reads nothing clinical. It takes events from the systems already in the room and seals them in order. | Testied makes no sensors and interprets no clinical data. It takes events from the systems already at the bedside and seals them in the order they occurred. |
| how | A record rewritten later gets a late stamp, and the check reports it. | A record altered later gets a late stamp, and verification reports it. |
| how | goes to people outside the hospital. Any rewrite before a checkpoint fails, even with the key. | goes to parties outside the hospital. Any alteration before a checkpoint fails verification, even with the key. |
| tamper | <h3>Change the record</h3> | <h3>Alter the record</h3> |
| tamper | Record 3. Rewrite what was decided. | Record 3. Change what was decided. |
| scope | <span>Staff arrival, how it was proven, and what was done<small>Badge reads and nurse-call cancels count as proof; typed times are marked as typed.</small></span> | <span>Staff arrival at the bedside, how it was verified, and actions taken<small>Badge reads and nurse-call cancels count as evidence; manually entered times are marked as entered.</small></span> |
| scope | <span>Guardian notifications with their delivery receipts</span> | <span>Guardian notifications with their message receipts</span> |
| scope | <span>Read sensor data, predict falls or detect delirium</span> | <span>Interpret sensor data, predict falls or detect delirium</span> |
| scope | <span>Raise clinical alerts or advise on care</span> | <span>Raise clinical alerts or give treatment advice</span> |
| delivery | when the hospital has monitored and explained as required. Both have to be shown from records. | when the hospital has monitored as required and met its duty to explain. Both have to be proven from the record. |
| delivery | A missing sample breaks the line; nothing is filled in. | A missing sample breaks the line; nothing is interpolated. |
| delivery | <h4>Decision to delivery</h4> | <h4>Decision-to-delivery</h4> |
| delivery | <h4>Monitoring gap</h4> | <h4>Fetal monitoring gap</h4> |
| delivery | as a note written afterwards could. The sealed hash no longer matches, and the decision-to-delivery time can no longer be relied on. | as a late entry written afterwards could. The sealed hash no longer matches, and the decision-to-delivery interval can no longer be relied on. |
| delivery | <summary>Anaesthesia EEG output, as the device sent it (9 records)</summary> | <summary>Anaesthesia-depth EEG output, as the device sent it (9 records)</summary> |
| rooms | A night handover, a bed exit, the caregiver at 38 s and the nurse at 1 min 42 s, then the guardian told. | Night-shift handover, a bed-exit alarm, the caregiver at the bedside in 38 s and the nurse in 1 min 42 s, then the guardian notified. |
| rooms | The order with every item Annex 7 asks for, the guardian’s consent, observations every 15 minutes, the release, then the guardian told. | A restraint order with every item Annex 7 requires, the guardian’s consent, observations every 15 minutes, release, then the guardian notified. |
| rooms | and the delivery 12.8 minutes after the decision. | and a decision-to-delivery interval of 12.8 minutes. |
| status | <small>Fetal monitoring, a sealed monitoring gap, decision, consent, anaesthesia EEG output as sent, delivery. Not yet connected to a hospital's devices.</small> | <small>CTG fetal monitoring, a sealed monitoring gap, caesarean decision, consent, anaesthesia-depth EEG output as sent, delivery. Not yet connected to hospital devices.</small> |
| pricing | <span>Guardian notifications with delivery receipts</span> | <span>Guardian notifications with message receipts</span> |
| pricing | <span>Dossiers for courts and audits, kept verifiable for 10 years</span> | <span>Record bundles for litigation and audits, verifiable for 10 years</span> |
| pricing | <p class="plan-for">Labour, delivery and caesarean rooms</p> | <p class="plan-for">Labour and delivery rooms and caesarean ORs</p> |
| pricing | <span>Fetal monitoring segments, sealed as recorded</span> | <span>CTG segments, sealed as they are recorded</span> |
| pricing | <span>Monitoring gaps sealed as their own records</span> | <span>Fetal monitoring gaps sealed as their own records</span> |
| pricing | <span>Decision-to-delivery time from the systems that knew it</span> | <span>Decision-to-delivery interval from the systems that recorded it</span> |
| pricing | <span>Explanation and consent, with missing items sealed as gaps</span> | <span>Disclosure and informed consent, with missing items sealed as gaps</span> |
| about | Directors of quality and patient safety, hospital counsel, and heads of obstetrics who need records that hold up years later without adding a single click for the nurses who make them. | Quality and patient-safety directors, nursing leadership, health-information, legal and risk-management staff, and heads of obstetrics who need records that hold up years later, without adding a single click for the nurses who write them. |
| json tw-strings | "T1_SENSOR_EVENT": "Bed exit detected", | "T1_SENSOR_EVENT": "Bed-exit alarm", |
| json tw-strings | "T1_SENSOR_EVENT": "From the bed-exit radar, as sent", | "T1_SENSOR_EVENT": "Radar sensor output, as sent", |
| json tw-strings | "T2_STAFF_RESPONSE": "{role} · arrived after {s} s", | "T2_STAFF_RESPONSE": "{role} · {s} s after the alarm", |
| json tw-strings | "restraintNotUsed": "Not used; alternatives recorded", | "restraintNotUsed": "Not used; alternatives documented", |
| json tw-strings | "deliveredYes": "Delivery receipt sealed", | "deliveredYes": "Message receipt sealed", |
| json tw-strings | "deliveredNo": "No delivery receipt" | "deliveredNo": "No message receipt" |
| json ob-strings | "chartTitle": "Fetal heart rate, contractions and anaesthesia EEG output, as sealed", | "chartTitle": "Fetal heart rate, uterine contractions and anaesthesia-depth EEG output, as sealed", |
| json ob-strings | consent, EEG output from the operating room as the device sent it | consent, anaesthesia-depth EEG output from the operating room as the device sent it |
| json ob-strings | "trackUc": "Contractions, mmHg", | "trackUc": "Uterine contractions, mmHg", |
| json ob-strings | "trackEeg": "Anaesthesia EEG output, as sent (OR-1)", | "trackEeg": "Anaesthesia-depth EEG, as sent (OR-1)", |
| json ob-strings | It matches the value sealed with the delivery. | It matches the value sealed in the delivery record. |
| json ob-strings | "ddiDiffers": "Does not match the {m} min sealed with the delivery.", | "ddiDiffers": "Does not match the {m} min sealed in the delivery record.", |
| json ob-strings | "gapDetail": "No trace from {a} to {b}. | "gapDetail": "No CTG trace from {a} to {b}. |
| json ob-strings | "consentDetail": "Explained by {who}, {n} items; form hash {hash}….", | "consentDetail": "Disclosed by {who}, {n} items; consent form hash {hash}….", |
| json ob-strings | Testied does not read them. | Testied does not interpret them. |
| json room-config | "label": "Anaesthesia EEG output, OR-1" | "label": "Anaesthesia-depth EEG, OR-1" |
| json room-config | "label": "Decision and consent, LDR-2" | "label": "Caesarean decision and consent, LDR-2" |

## public/room/index.html — 11 edits, 11 string occurrences

| Section | Before | After |
|---|---|---|
| room-strings ko | W, A, S, D 또는 방향키로 걷고 돌아섭니다. | W, A, S, D 또는 방향키로 이동·회전합니다. |
| room-strings ko | "building": "3D 공간을 짓는 중…", | "building": "3D 공간을 구성하는 중…", |
| room-strings ko | W A S D나 방향키로 걷거나, 바닥을 누르면 그 자리로 갑니다. | W A S D나 방향키로 이동하거나, 바닥을 누르면 그 위치로 갑니다. |
| room-strings ko | 바닥을 누르면 그 자리로 걸어갑니다. | 바닥을 누르면 그 위치로 이동합니다. |
| room-strings ko | "lookAt": "가 보기:", | "lookAt": "이동:", |
| room-strings ko | "turnLeft": "왼쪽으로 돌기", | "turnLeft": "왼쪽으로 회전", |
| room-strings ko | "turnRight": "오른쪽으로 돌기", | "turnRight": "오른쪽으로 회전", |
| room-strings ko | "reset": "처음 자리로", | "reset": "처음 위치로", |
| room-strings ko | "badge": "생성된 공간 · 설명용이며 검증에는 쓰지 않습니다", | "badge": "생성 이미지 · 설명용이며 검증에 쓰지 않습니다", |
| room-strings ko | "detailBuilding": "짓는 중…", | "detailBuilding": "구성하는 중…", |
| room-strings en | "badge": "Generated room · illustration only, never used in a check", | "badge": "Generated room · illustration only, never used in verification", |

## public/scripts/*.js — no changes

No user-visible Korean literals; all visible strings are read from the HTML JSON blocks. Logic untouched.
## Generated side effects

- `public/fonts/pretendard-ko-cf57ed7e79.woff2` → `public/fonts/pretendard-ko-4f49249b0b.woff2` (tools/subset_font.py; 484 chars, 371 Hangul). References in `public/styles/site.css` and `public/ko/index.html` preload updated by the tool.

## Verification

- `node tools/check_site.mjs` → All 83 checks pass. `node --test tests/` → 43/43 pass.
- Tag/attribute structure identical to the pre-edit backup (1182/1182/82 tags, 0 attribute diffs outside alt/content text); all JSON blocks parse with identical keys and numbers; `{placeholder}` sets identical.
- Local render (127.0.0.1, 1440px and 375px, ko and en): no element overflow, no horizontal scroll; hero, delivery and room ledgers verify.

## Not in scope, left unchanged (owner may want to align)

- `public/scene/*.json` pin labels (shown inside the 3D room): ko "침상 이탈 감지", "간호사 도착", "신체보호대 결정", "신체보호대 지시와 해제", "15분마다 관찰", "마취 심도 뇌파, 보낸 그대로", "태아 감시 기록(공백 포함)"; en "Bed exit detected", "Nurse arrived", "Restraint order and release", etc.
- `README.md` still says "병원 돌봄 사건".
