(function () {
  "use strict";

  const EMBEDDED_BUNDLE = {
  "schema": "TESTIED-CLINICAL-SANDBOX-V1",
  "environment": "SYNTHETIC_SANDBOX",
  "synthetic_only": true,
  "contains_phi": false,
  "production_phi_records": 0,
  "regulatory_and_evidentiary_boundary": {
    "hipaa_45_cfr_164_514c": "Under 45 CFR §164.514(c), patient-derived cryptographic hashes are treated as PHI/re-identification codes by default until institutionally cleared. This sandbox bundle contains 100% synthetic dry-lab fixtures and zero patient-derived hashes.",
    "evidentiary_scope": "Tamper-evident integrity and time-existence verification supporting electronic evidence authentication workflows such as FRE 902(13)/(14). Admissibility and clinical truth are determined solely by the court and clinicians.",
    "phi_disclosure_separation": "Cryptographic receipt verification is strictly separated from medical-record disclosure, which remains governed by hospital HIM/Legal authorization under 45 CFR §164.512 and applicable national law."
  },
  "root_statement_sha256": "d690a0d9a85208168da1591a5d5416b5bb7004d73e92ce721d402b472d68cd6f",
  "root_statement": {
    "schema": "TESTIED-CLINICAL-SANDBOX-ROOT-V1",
    "environment": "SYNTHETIC_SANDBOX",
    "contains_phi": false,
    "production_phi_records": 0,
    "leaf_domain": "TESTIED-CLINICAL-LEAF-V1",
    "checkpoint_signature_domain": "TESTIED-CLINICAL-SANDBOX-DEMO-V1",
    "signing_key": {
      "algorithm": "Ed25519",
      "key_scope": "DEMO-KEY-NOT-FOR-PRODUCTION",
      "public_key_hex": "083334f0e21005d84f8eaa7bd2fc5c474698ba24d880a2061502f4d419fd72cf",
      "fingerprint_sha256": "bbf8a24f7d656ce82219b8450d32e211a398d2b291d7f4722570e18eeaa0d773",
      "trust_notice": "Public deterministic synthetic-sandbox key for browser and offline protocol verification only. Never used for hospital production signing."
    },
    "checkpoint_4": {
      "body": {
        "checkpoint_id": "CP-SYNTH-20261218-0004",
        "environment": "SYNTHETIC_SANDBOX",
        "issued_at_utc": "2026-12-18T08:31:05Z",
        "key_fingerprint_sha256": "bbf8a24f7d656ce82219b8450d32e211a398d2b291d7f4722570e18eeaa0d773",
        "key_scope": "DEMO-KEY-NOT-FOR-PRODUCTION",
        "merkle_algorithm": "RFC6962-SHA256",
        "root_hash": "84b42649a50302cf7f5252f5b16cef5b12f5ddd51389bd64c265f60e1d8db13d",
        "signer_pubkey_hex": "083334f0e21005d84f8eaa7bd2fc5c474698ba24d880a2061502f4d419fd72cf",
        "tree_size": 4
      },
      "signature_hex": "450f973693ca308484bee613140d8c67b0d21b842e310dcd350c47ab085d66d99a935e53a09fd89deeb650822ce3f040c806b2588c28e3fe9e30567bfd223d0f"
    },
    "checkpoint_8": {
      "body": {
        "checkpoint_id": "CP-SYNTH-20261218-0008",
        "environment": "SYNTHETIC_SANDBOX",
        "issued_at_utc": "2026-12-18T08:35:05Z",
        "key_fingerprint_sha256": "bbf8a24f7d656ce82219b8450d32e211a398d2b291d7f4722570e18eeaa0d773",
        "key_scope": "DEMO-KEY-NOT-FOR-PRODUCTION",
        "merkle_algorithm": "RFC6962-SHA256",
        "prior_checkpoint_id": "CP-SYNTH-20261218-0004",
        "prior_root_hash": "84b42649a50302cf7f5252f5b16cef5b12f5ddd51389bd64c265f60e1d8db13d",
        "prior_tree_size": 4,
        "root_hash": "4cef8c1e7d8afb5a614c2f12626bc0e98c0f9f86b34a57a0fd79ee823697a6f3",
        "signer_pubkey_hex": "083334f0e21005d84f8eaa7bd2fc5c474698ba24d880a2061502f4d419fd72cf",
        "tree_size": 8
      },
      "signature_hex": "ac691886c3cfdb74868994f123220aeee71a8347bbe88ef0104ac92ba6f48e16f922eed44983ab5e952d05ba529e94f53ba7b273b70ac2b2fbc3d58a6f00f201"
    },
    "consistency_proof_4_to_8": [
      "1d9dc90d5d770f3c21088d417f9ede42c1b9429c60f8035ce95186a30e8cc765"
    ]
  },
  "dual_tsa_anchor": {
    "sillok_receipt_id": "S-20261218-5671",
    "anchored_file": "public/data/clinical-sandbox-root.json",
    "anchored_file_sha256": "d690a0d9a85208168da1591a5d5416b5bb7004d73e92ce721d402b472d68cd6f",
    "anchored_at_utc": "2026-12-18T08:49:38Z",
    "rfc3161_authorities": [
      "DigiCert",
      "Certum"
    ],
    "historical_freetsa_note": "Historical 2026-11-09 ward/delivery demo ledgers retain archived FreeTSA tokens (freetsa.org offline since 2026-12-07); current clinical evaluation checkpoints use dual independent RFC 3161 authorities (DigiCert + Certum) plus OpenTimestamps."
  },
  "events": [
    {
      "seq": 1,
      "stream_id": "SYNTH-WARD-302B",
      "event_type": "WARD_BED_EXIT_RADAR",
      "recorded_at_utc": "2026-12-18T08:00:02Z",
      "synthetic_fixture": true,
      "verdict": "PASS",
      "summary": "Bed-exit mmWave radar trigger captured as sent (zero patient identifiers).",
      "metrics": {
        "sensor_latency_ms": 42,
        "ward_unit": "SYNTH-3W"
      }
    },
    {
      "seq": 2,
      "stream_id": "SYNTH-WARD-302B",
      "event_type": "WARD_NURSE_BEDSIDE_ARRIVAL",
      "recorded_at_utc": "2026-12-18T08:00:21Z",
      "synthetic_fixture": true,
      "verdict": "PASS",
      "summary": "Nurse RFID badge tap at bedside 19.4 s after bed-exit trigger.",
      "metrics": {
        "response_seconds": 19.4,
        "verification_mode": "RFID_BADGE_TAP"
      }
    },
    {
      "seq": 3,
      "stream_id": "SYNTH-LDR-02",
      "event_type": "OB_CTG_MONITORING_GAP_SEALED",
      "recorded_at_utc": "2026-12-18T08:06:00Z",
      "synthetic_fixture": true,
      "verdict": "HOLD",
      "summary": "6.0-minute fetal heart-rate monitoring pause explicitly sealed as an immutable gap entry.",
      "metrics": {
        "gap_minutes": 6,
        "sample_rate_hz": 4
      }
    },
    {
      "seq": 4,
      "stream_id": "SYNTH-LDR-02",
      "event_type": "OB_CAESAREAN_DECISION_DDI_ANCHOR",
      "recorded_at_utc": "2026-12-18T08:31:00Z",
      "synthetic_fixture": true,
      "verdict": "PASS",
      "summary": "Emergency caesarean decision-to-delivery interval anchored at 25.0 minutes.",
      "metrics": {
        "ddi_minutes": 25,
        "missing_consent_fields": 0
      }
    },
    {
      "seq": 5,
      "stream_id": "SYNTH-GALENOS-B03-ECG",
      "event_type": "GALENOS_B03_ECG_SCOPE_GATE",
      "recorded_at_utc": "2026-12-18T08:32:10Z",
      "synthetic_fixture": true,
      "verdict": "HOLD",
      "audit_state": "OUT_OF_SCOPE_SINGLE_LEAD_MI",
      "summary": "10-second Lead-I single-lead ECG acute MI rule-out claim blocked; routed to mandatory 12-lead ECG.",
      "metrics": {
        "claim_id": "C3_10S_1LEAD_MI_SCREEN",
        "auroc_12lead": 0.944,
        "auroc_1lead": 0.7459,
        "delta_auroc": -0.1981,
        "relative_auprc_drop_pct": 57.97
      }
    },
    {
      "seq": 6,
      "stream_id": "SYNTH-GALENOS-B03-ECG",
      "event_type": "CLINICIAN_12LEAD_ESCALATION_ACK",
      "recorded_at_utc": "2026-12-18T08:33:04Z",
      "synthetic_fixture": true,
      "verdict": "HOLD",
      "summary": "Ordering clinician acknowledged Lead-I attenuation HOLD and ordered standard 12-lead diagnostic ECG.",
      "metrics": {
        "escalation_order": "DIAGNOSTIC_12_LEAD_ECG",
        "override_attempted": false
      }
    },
    {
      "seq": 7,
      "stream_id": "SYNTH-GALENOS-M2-DUR",
      "event_type": "GALENOS_M2_DUR_MISSING_EGFR_GATE",
      "recorded_at_utc": "2026-12-18T08:34:18Z",
      "synthetic_fixture": true,
      "verdict": "HOLD",
      "summary": "Renally cleared prescription held automatically because mandatory eGFR laboratory value was absent.",
      "metrics": {
        "egfr_present": false,
        "fail_closed_gate": "M2_CLINICAL_CONTEXT_COMPLETENESS"
      }
    },
    {
      "seq": 8,
      "stream_id": "SYNTH-MERKLE-WINDOW-02",
      "event_type": "MERKLE_BATCH_WINDOW_CLOSE",
      "recorded_at_utc": "2026-12-18T08:35:00Z",
      "synthetic_fixture": true,
      "verdict": "PASS",
      "summary": "Per-minute batch Merkle checkpoint closed across 8 synthetic events for dual-TSA anchoring.",
      "metrics": {
        "window_events": 8,
        "network_phi_bytes_egressed": 0
      }
    }
  ],
  "inclusion_proofs": [
    {
      "seq": 1,
      "leaf_index": 0,
      "leaf_hash": "48e2481570989d2e6b89d2845df72e5b8e37d9bfc664f850692003d266bc5829",
      "tree_size": 8,
      "audit_path": [
        "60d323c37df63626bb07256e7e56d77e413511620ce2f31eaa722c7c96c4cd56",
        "75b606d42d888b1100093db2c1c6d32154bee3a5f62407a6fc8b0f58ce0cff21",
        "1d9dc90d5d770f3c21088d417f9ede42c1b9429c60f8035ce95186a30e8cc765"
      ]
    },
    {
      "seq": 2,
      "leaf_index": 1,
      "leaf_hash": "60d323c37df63626bb07256e7e56d77e413511620ce2f31eaa722c7c96c4cd56",
      "tree_size": 8,
      "audit_path": [
        "48e2481570989d2e6b89d2845df72e5b8e37d9bfc664f850692003d266bc5829",
        "75b606d42d888b1100093db2c1c6d32154bee3a5f62407a6fc8b0f58ce0cff21",
        "1d9dc90d5d770f3c21088d417f9ede42c1b9429c60f8035ce95186a30e8cc765"
      ]
    },
    {
      "seq": 3,
      "leaf_index": 2,
      "leaf_hash": "d6a11688b0a3ca82ba8036f47429b897f8a052cb5923aea3fabdcfdfc3b09c81",
      "tree_size": 8,
      "audit_path": [
        "bc3df36d2b8126895f966245faf74a0b76637f4207676620bcd0b064c150d4f3",
        "a6d3c4bc162e8f6c7e921655776d79b01dc951dc7493e0661c61ec3e8328b38b",
        "1d9dc90d5d770f3c21088d417f9ede42c1b9429c60f8035ce95186a30e8cc765"
      ]
    },
    {
      "seq": 4,
      "leaf_index": 3,
      "leaf_hash": "bc3df36d2b8126895f966245faf74a0b76637f4207676620bcd0b064c150d4f3",
      "tree_size": 8,
      "audit_path": [
        "d6a11688b0a3ca82ba8036f47429b897f8a052cb5923aea3fabdcfdfc3b09c81",
        "a6d3c4bc162e8f6c7e921655776d79b01dc951dc7493e0661c61ec3e8328b38b",
        "1d9dc90d5d770f3c21088d417f9ede42c1b9429c60f8035ce95186a30e8cc765"
      ]
    },
    {
      "seq": 5,
      "leaf_index": 4,
      "leaf_hash": "fd4781ffdbbb40e6197708c349ac5a356f3aabadd79db5f51f0931b1768250d3",
      "tree_size": 8,
      "audit_path": [
        "a6f93831cdae26f454596e61fd41428ecddf3e9b8aff4c268971a5c8d46c9964",
        "4dcedd0eabb5f0de0f3a117f2dce4589bbb2ea03d5c3c2dc3f5cfa9e5ef89596",
        "84b42649a50302cf7f5252f5b16cef5b12f5ddd51389bd64c265f60e1d8db13d"
      ]
    },
    {
      "seq": 6,
      "leaf_index": 5,
      "leaf_hash": "a6f93831cdae26f454596e61fd41428ecddf3e9b8aff4c268971a5c8d46c9964",
      "tree_size": 8,
      "audit_path": [
        "fd4781ffdbbb40e6197708c349ac5a356f3aabadd79db5f51f0931b1768250d3",
        "4dcedd0eabb5f0de0f3a117f2dce4589bbb2ea03d5c3c2dc3f5cfa9e5ef89596",
        "84b42649a50302cf7f5252f5b16cef5b12f5ddd51389bd64c265f60e1d8db13d"
      ]
    },
    {
      "seq": 7,
      "leaf_index": 6,
      "leaf_hash": "04da05ff946926ee6222ff419e947e3a3309751e2e01464f3ea18290acea9c19",
      "tree_size": 8,
      "audit_path": [
        "9dbe44402d230ce814e43cf8df1bc5c253439941b7edb815d3ca19db64249f8f",
        "00d8ed8b092445f587fb12207f6a00740fe19e7878c30a2ccd383f992b10b3f6",
        "84b42649a50302cf7f5252f5b16cef5b12f5ddd51389bd64c265f60e1d8db13d"
      ]
    },
    {
      "seq": 8,
      "leaf_index": 7,
      "leaf_hash": "9dbe44402d230ce814e43cf8df1bc5c253439941b7edb815d3ca19db64249f8f",
      "tree_size": 8,
      "audit_path": [
        "04da05ff946926ee6222ff419e947e3a3309751e2e01464f3ea18290acea9c19",
        "00d8ed8b092445f587fb12207f6a00740fe19e7878c30a2ccd383f992b10b3f6",
        "84b42649a50302cf7f5252f5b16cef5b12f5ddd51389bd64c265f60e1d8db13d"
      ]
    }
  ]
};

  const SPKI_ED25519_PREFIX = new Uint8Array([
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
  ]);

  const COPY = {
    en: {
      toggleBtn: "한국어",
      eyebrow: "CLINICAL EVALUATION EDITION · EXTENSION-FREE · ZERO CRYPTO TOKENS",
      title: "Sillok Clinical Evidence Verifier",
      subtitle: "Browser-RAM WebCrypto verifier · CSP connect-src 'none' · 0 bytes network egress · 0 real patient PHI",
      synthBadge: "SYNTHETIC DRY-LAB FIXTURE — ZERO REAL PATIENT PHI",
      synthCopy:
        "All 8 clinical and algorithmic audit events below are 100% synthetic dry-lab fixtures (0 custodial hospital records). Cryptographic verification executes entirely in local browser RAM with outbound network connections blocked by HTTP Content-Security-Policy.",
      kpiEgressLbl: "Outbound Network Egress",
      kpiEgressVal: "0 B",
      kpiEgressSub: "Enforced by CSP connect-src 'none'",
      kpiSurfaceLbl: "Extension & Token Surface",
      kpiSurfaceVal: "0",
      kpiSurfaceSub: "No browser extension · no ERC-20/NFT",
      kpiMerkleLbl: "RFC 6962 Merkle Proofs",
      kpiMerkleSub: "Inclusion + 4 to 8 consistency",
      kpiAnchorLbl: "Dual RFC 3161 Anchor",
      kpiAnchorSub: "DigiCert + Certum + OpenTimestamps",
      btnClean: "Verify Clean Sandbox Bundle",
      btnTamperEcg: "Simulate 1-Byte Tamper (ECG HOLD to PASS)",
      btnTamperRollback: "Simulate Split-View Rollback (4 to 8)",
      btnDownload: "Download Bundle JSON",
      fileLabel: "Verify a local JSON bundle in browser RAM (0 bytes uploaded)",
      verdictPassTitle: "INTEGRITY VALID (Partial Browser Scope — Demo Sandbox)",
      verdictPassDetail:
        "All 8 RFC 6962 leaf hashes, 8 inclusion paths, the 4-to-8 consistency proof, both Ed25519 demo checkpoint signatures (DEMO-KEY-NOT-FOR-PRODUCTION), and root statement SHA-256 verified in browser RAM. Full RFC 3161/CMS/X.509 and RFC 4998 ERS checks run offline via testied_verify.py.",
      dsiPassTitle: "INTEGRITY VALID (GALENOS DSI exemplar, self-attested)",
      dsiPassDetail: (n) =>
        `All ${n} DSI track leaves, their RFC 6962 inclusion paths and the Merkle root match. No headline verdict was raised and no burned holdout was used again. The file carries no signature or time stamp, so none was checked.`,
      dsiLeavesLbl: "DSI track leaves and inclusion paths",
      dsiRootLbl: (n) => `DSI Merkle root (tree_size = ${n})`,
      dsiRulesLbl: "Verdict, holdout and disclosure rules",
      dsiRulesOk: "No violations",
      verdictFailTitle: "VERIFICATION FAILED — TAMPER OR ROLLBACK DETECTED",
      verdictWarnTitle: "PARTIAL CHECK — ED25519 NOT SUPPORTED BY BROWSER",
      tblSeq: "Seq",
      tblStream: "Stream & Event Type",
      tblVerdict: "Clinical Gate",
      tblLeaf: "Computed RFC 6962 Leaf SHA-256",
      tblProof: "Inclusion Check",
      passChip: "PASS",
      failChip: "FAIL",
      checkRootLbl: "Root Statement SHA-256 (DigiCert + Certum S-20261218-5671)",
      checkRoot8Lbl: "Checkpoint #2 Merkle Root (tree_size = 8)",
      checkRoot4Lbl: "Checkpoint #1 Merkle Root (tree_size = 4)",
      checkConsLbl: "RFC 6962 Append-Only Consistency (4 to 8)",
      checkSigLbl: "Ed25519 Signatures & Demo Key Scope",
      checkFileLoaded: "Loaded local file: ",
      checkFileErr: "Invalid JSON bundle: ",
      summaryCardTitle: "Cryptographic & Regulatory Boundary Summary",
      EventsCardTitle: "Event-Level RFC 6962 Leaf & Merkle Inclusion Audit",
      b1Title: "45 CFR §164.514(c) Default-PHI Boundary",
      b1Body:
        "Patient-derived hashes are treated as protected re-identification codes by default until cleared by institutional governance. Stage-2 dry-lab evaluation uses 100% synthetic non-patient fixtures.",
      b2Title: "Tamper-Evident Authentication (FRE 902(13)/(14))",
      b2Body:
        "Proves a digital record has not changed since sealing and binds existence time via dual independent RFC 3161 authorities (DigiCert and Certum). Legal admissibility and clinical truth are decided solely by the court and clinicians.",
      b3Title: "Key Domain Separation & PHI Disclosure Separation",
      b3Body:
        "This sandbox uses a public deterministic key tagged DEMO-KEY-NOT-FOR-PRODUCTION. Production hospital keys belong in an isolated KMS or hospital HSM, and record disclosure remains governed by hospital HIM/Legal under 45 CFR §164.512.",
      navBackTestied: "Back to TESTIED",
      navBackWallet: "Sillok Portal",
    },
    ko: {
      toggleBtn: "EN",
      eyebrow: "임상 평가 전용 에디션 · 확장프로그램 불필요 · 가상자산 토큰 0건",
      title: "실록 임상 증거 오프라인 검증기",
      subtitle: "브라우저 메모리(RAM) WebCrypto 검증 · CSP connect-src 'none' · 외부 전송 0바이트 · 실제 환자 PHI 0건",
      synthBadge: "합성 드라이랩 픽스처 — 실제 환자 의료정보(PHI) 0건",
      synthCopy:
        "아래 8건의 임상·알고리즘 감사 이벤트는 전량 비환자 합성 드라이랩 픽스처(실제 병원 수탁 기록 0건)입니다. 모든 암호학적 검증은 브라우저 로컬 메모리에서만 수행되며 외부 네트워크 연결은 HTTP CSP 헤더로 원천 차단됩니다.",
      kpiEgressLbl: "외부 네트워크 전송량",
      kpiEgressVal: "0 B",
      kpiEgressSub: "CSP connect-src 'none' 강제 차단",
      kpiSurfaceLbl: "확장프로그램 · 토큰 표면",
      kpiSurfaceVal: "0",
      kpiSurfaceSub: "지갑 확장 불필요 · ERC-20/NFT 없음",
      kpiMerkleLbl: "RFC 6962 머클 증명",
      kpiMerkleSub: "포함 증명 + 4에서 8 일관성 증명",
      kpiAnchorLbl: "이중 RFC 3161 시점확인",
      kpiAnchorSub: "DigiCert + Certum + OpenTimestamps",
      btnClean: "정상 샌드박스 묶음 검증",
      btnTamperEcg: "1바이트 위변조 시험 (심전도 HOLD를 PASS로 변조)",
      btnTamperRollback: "이중 원장 롤백 시험 (크기 4에서 8 일관성 훼손)",
      btnDownload: "번들 JSON 내려받기",
      fileLabel: "로컬 JSON 번들 파일 검증 (브라우저 RAM 전용 · 서버 업로드 0바이트)",
      verdictPassTitle: "무결성 일치 (브라우저 부분 검증 범위 — 시연 샌드박스)",
      verdictPassDetail:
        "8개 RFC 6962 리프 해시, 8개 머클 포함 경로, 크기 4에서 8 일관성 증명, 시연용 Ed25519 체크포인트 서명 2건(DEMO-KEY-NOT-FOR-PRODUCTION), 루트 성명서 SHA-256이 브라우저 메모리에서 일치합니다. 완전한 RFC 3161/CMS/X.509 및 RFC 4998 ERS 검증은 아래 오프라인 CLI(testied_verify.py)로 실행합니다.",
      dsiPassTitle: "무결성 일치 (GALENOS DSI 자체 선언 예시)",
      dsiPassDetail: (n) =>
        `DSI 트랙 ${n}건의 리프 해시, RFC 6962 포함 경로, 머클 루트가 모두 일치합니다. 대표 판정을 올리거나 이미 쓴 홀드아웃을 다시 추론한 트랙은 없습니다. 이 파일에는 서명과 시점확인이 없어 검사하지 않았습니다.`,
      dsiLeavesLbl: "DSI 트랙 리프 해시와 포함 경로",
      dsiRootLbl: (n) => `DSI 머클 루트 (tree_size = ${n})`,
      dsiRulesLbl: "판정·홀드아웃·고지 규칙",
      dsiRulesOk: "위반 없음",
      verdictFailTitle: "검증 실패 — 사후 데이터 변조 또는 롤백 탐지",
      verdictWarnTitle: "부분 검증 — 현재 브라우저가 WebCrypto Ed25519를 지원하지 않음",
      tblSeq: "순번",
      tblStream: "스트림 및 이벤트 유형",
      tblVerdict: "임상 게이트",
      tblLeaf: "재계산된 RFC 6962 리프 SHA-256",
      tblProof: "머클 포함 검증",
      passChip: "일치",
      failChip: "불일치",
      checkRootLbl: "루트 성명서 SHA-256 (DigiCert + Certum S-20261218-5671)",
      checkRoot8Lbl: "체크포인트 #2 머클 루트 (tree_size = 8)",
      checkRoot4Lbl: "체크포인트 #1 머클 루트 (tree_size = 4)",
      checkConsLbl: "RFC 6962 추가 전용 일관성 증명 (4에서 8)",
      checkSigLbl: "Ed25519 체크포인트 서명 및 시연 키 도메인 분리",
      checkFileLoaded: "로컬 파일 검증: ",
      checkFileErr: "유효하지 않은 JSON 번들: ",
      summaryCardTitle: "암호학적 검증 상세 및 규제·증거법 경계",
      EventsCardTitle: "이벤트별 RFC 6962 리프 해시 및 머클 포함 감사",
      b1Title: "45 CFR §164.514(c) 환자 파생 해시 기본 보호 경계",
      b1Body:
        "미국 HIPAA 45 CFR §164.514(c)에 따라 환자 기록에서 파생된 해시는 기관 승인 전까지 보호 대상 재식별 코드로 보수적 취급합니다. 2단계 드라이랩 검증은 100% 비환자 합성 픽스처만 사용합니다.",
      b2Title: "위변조 탐지 가능(Tamper-Evident) 진정성립 보조 (FRE 902(13)/(14))",
      b2Body:
        "봉인 이후 전자기록의 미변경 여부와 독립된 두 RFC 3161 기관(DigiCert 및 Certum) 기준 존재 시점을 입증합니다. 법적 증거능력 채택 여부와 임상적 진실성은 오직 법원과 의료진이 판단합니다.",
      b3Title: "시연 키 도메인 분리 및 의무기록 제출 분리",
      b3Body:
        "이 샌드박스는 DEMO-KEY-NOT-FOR-PRODUCTION 표지가 붙은 공개 결정론 키를 사용합니다. 실제 병원 운영 키는 분리된 KMS나 병원 HSM에 보관하며, 의무기록 열람·제출은 45 CFR §164.512 및 의료법에 따른 병원 의무기록·법무 승인 절차를 따릅니다.",
      navBackTestied: "TESTIED 홈으로",
      navBackWallet: "Sillok 포털",
    },
  };

  let currentLang = document.documentElement.lang === "ko" ? "ko" : "en";
  let activeBundle = deepClone(EMBEDDED_BUNDLE);
  let activeModeNote = "";

  function deepClone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function compareCodePoints(a, b) {
    const sa = String(a);
    const sb = String(b);
    let i = 0;
    let j = 0;
    while (i < sa.length && j < sb.length) {
      const ca = sa.codePointAt(i);
      const cb = sb.codePointAt(j);
      if (ca !== cb) return ca < cb ? -1 : 1;
      i += ca > 0xffff ? 2 : 1;
      j += cb > 0xffff ? 2 : 1;
    }
    return i < sa.length ? 1 : j < sb.length ? -1 : 0;
  }

  function canonicalJson(value) {
    if (value === null || typeof value !== "object") {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
    }
    const keys = Object.keys(value).sort(compareCodePoints);
    return (
      "{" +
      keys
        .filter((k) => value[k] !== undefined)
        .map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k]))
        .join(",") +
      "}"
    );
  }

  function hexToBytes(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
      return null;
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToHex(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i++) {
      s += u8[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  async function sha256Bytes(u8) {
    const digest = await crypto.subtle.digest("SHA-256", u8);
    return new Uint8Array(digest);
  }

  async function computeLeafHashHex(leafDomain, eventObj, sep = "\n") {
    const enc = new TextEncoder();
    const payload = concatBytes(
      new Uint8Array([0x00]),
      enc.encode(leafDomain + sep),
      enc.encode(canonicalJson(eventObj))
    );
    return bytesToHex(await sha256Bytes(payload));
  }

  async function nodeHashBytes(leftU8, rightU8) {
    return sha256Bytes(concatBytes(new Uint8Array([0x01]), leftU8, rightU8));
  }

  async function verifyInclusionProof({ leafHashHex, leafIndex, treeSize, rootHashHex, auditPathHex }) {
    if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize) || leafIndex < 0 || leafIndex >= treeSize) {
      return false;
    }
    const r0 = hexToBytes(leafHashHex);
    if (!r0 || !Array.isArray(auditPathHex)) return false;
    let fn = leafIndex;
    let sn = treeSize - 1;
    let r = r0;
    for (const stepHex of auditPathHex) {
      const p = hexToBytes(stepHex);
      if (!p || sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = await nodeHashBytes(p, r);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = await nodeHashBytes(r, p);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && bytesToHex(r) === rootHashHex;
  }

  async function verifyConsistencyProof({ firstSize, secondSize, firstRootHex, secondRootHex, proofHex }) {
    if (!Number.isInteger(firstSize) || !Number.isInteger(secondSize) || firstSize <= 0 || firstSize > secondSize) {
      return false;
    }
    if (firstSize === secondSize) {
      return firstRootHex === secondRootHex && Array.isArray(proofHex) && proofHex.length === 0;
    }
    if (!Array.isArray(proofHex) || proofHex.length === 0) return false;
    const pathBufs = [];
    for (const h of proofHex) {
      const b = hexToBytes(h);
      if (!b) return false;
      pathBufs.push(b);
    }
    const firstRootBytes = hexToBytes(firstRootHex);
    if (!firstRootBytes) return false;

    let idx = 0;
    let fn = firstSize - 1;
    let sn = secondSize - 1;
    while ((fn & 1) === 1) {
      fn >>= 1;
      sn >>= 1;
    }
    let fr;
    let sr;
    if (fn !== 0) {
      fr = pathBufs[idx];
      sr = pathBufs[idx];
      idx += 1;
    } else {
      fr = firstRootBytes;
      sr = firstRootBytes;
    }
    while (idx < pathBufs.length) {
      const c = pathBufs[idx];
      idx += 1;
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        fr = await nodeHashBytes(c, fr);
        sr = await nodeHashBytes(c, sr);
        while ((fn & 1) === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = await nodeHashBytes(sr, c);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && bytesToHex(fr) === firstRootHex && bytesToHex(sr) === secondRootHex;
  }

  async function verifyEd25519Checkpoint(pubKeyHex, sigDomain, checkpointObj) {
    const rawPub = hexToBytes(pubKeyHex);
    const sigBytes = hexToBytes(checkpointObj?.signature_hex || "");
    if (!rawPub || rawPub.length !== 32 || !sigBytes || sigBytes.length !== 64 || !checkpointObj?.body) {
      return { supported: true, ok: false };
    }
    try {
      const spki = concatBytes(SPKI_ED25519_PREFIX, rawPub);
      const key = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
      const msg = new TextEncoder().encode(sigDomain + "\n" + canonicalJson(checkpointObj.body));
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, msg);
      return { supported: true, ok };
    } catch (_err) {
      return { supported: false, ok: null };
    }
  }

  async function evaluateBundle(bundle) {
    const rs = bundle?.root_statement;
    if (!rs || !Array.isArray(bundle?.events) || !Array.isArray(bundle?.inclusion_proofs)) {
      throw new Error("Missing root_statement, events, or inclusion_proofs");
    }
    const leafDomain = rs.leaf_domain || "TESTIED-CLINICAL-LEAF-V1";
    const sigDomain = rs.checkpoint_signature_domain || "TESTIED-CLINICAL-SANDBOX-DEMO-V1";
    const pubHex = rs.signing_key?.public_key_hex || "";
    const pubBytes = hexToBytes(pubHex);
    const computedFp = pubBytes ? bytesToHex(await sha256Bytes(pubBytes)) : "";
    const keyFpOk = Boolean(pubBytes) && computedFp === rs.signing_key?.fingerprint_sha256;
    const keyScopeOk = rs.signing_key?.key_scope === "DEMO-KEY-NOT-FOR-PRODUCTION";

    const cp4 = rs.checkpoint_4;
    const cp8 = rs.checkpoint_8;
    const root8Hex = cp8?.body?.root_hash || "";
    const root4Hex = cp4?.body?.root_hash || "";

    const rootStmtBytes = new TextEncoder().encode(canonicalJson(rs) + "\n");
    const computedRootStmtSha = bytesToHex(await sha256Bytes(rootStmtBytes));
    const rootStmtOk =
      computedRootStmtSha === bundle.root_statement_sha256 &&
      computedRootStmtSha === bundle?.dual_tsa_anchor?.anchored_file_sha256;

    const rows = [];
    let leavesOkCount = 0;
    for (let i = 0; i < bundle.events.length; i++) {
      const ev = bundle.events[i];
      const proof = bundle.inclusion_proofs[i] || {};
      const computedLeaf = await computeLeafHashHex(leafDomain, ev);
      const storedLeafMatches = computedLeaf === proof.leaf_hash;
      const inclusionOk = await verifyInclusionProof({
        leafHashHex: computedLeaf,
        leafIndex: typeof proof.leaf_index === "number" ? proof.leaf_index : i,
        treeSize: cp8?.body?.tree_size || 0,
        rootHashHex: root8Hex,
        auditPathHex: proof.audit_path || [],
      });
      const rowOk = storedLeafMatches && inclusionOk;
      if (rowOk) leavesOkCount += 1;
      rows.push({
        seq: ev.seq,
        streamId: ev.stream_id,
        eventType: ev.event_type,
        verdict: ev.verdict,
        summary: ev.summary,
        computedLeaf,
        storedLeaf: proof.leaf_hash || "",
        storedLeafMatches,
        inclusionOk,
        rowOk,
      });
    }

    const consistencyOk = await verifyConsistencyProof({
      firstSize: cp4?.body?.tree_size || 0,
      secondSize: cp8?.body?.tree_size || 0,
      firstRootHex: root4Hex,
      secondRootHex: root8Hex,
      proofHex: rs.consistency_proof_4_to_8 || [],
    });

    const sig4 = await verifyEd25519Checkpoint(pubHex, sigDomain, cp4);
    const sig8 = await verifyEd25519Checkpoint(pubHex, sigDomain, cp8);
    const edSupported = sig4.supported && sig8.supported;
    const sigsOk = edSupported ? Boolean(sig4.ok && sig8.ok && keyFpOk && keyScopeOk) : keyFpOk && keyScopeOk;

    const allLeavesOk = rows.length > 0 && leavesOkCount === rows.length;
    const overallOk = allLeavesOk && consistencyOk && sigsOk && rootStmtOk;

    const failures = [];
    if (!allLeavesOk) {
      const badSeqs = rows.filter((r) => !r.rowOk).map((r) => "#" + r.seq).join(", ");
      failures.push("Leaf / Merkle inclusion mismatch on event " + badSeqs);
    }
    if (!consistencyOk) {
      failures.push("RFC 6962 consistency proof (tree_size 4 -> 8) failed");
    }
    if (edSupported && (!sig4.ok || !sig8.ok)) {
      failures.push("Ed25519 checkpoint signature verification failed");
    }
    if (!keyFpOk || !keyScopeOk) {
      failures.push("Signing key fingerprint or DEMO-KEY-NOT-FOR-PRODUCTION scope mismatch");
    }
    if (!rootStmtOk) {
      failures.push("Root statement SHA-256 differs from dual-TSA anchor S-20261218-5671");
    }

    return {
      overallOk,
      edSupported,
      leavesOkCount,
      totalLeaves: rows.length,
      consistencyOk,
      sig4Ok: sig4.ok,
      sig8Ok: sig8.ok,
      keyFpOk,
      keyScopeOk,
      rootStmtOk,
      computedRootStmtSha,
      root4Hex,
      root8Hex,
      pubkeyFp: computedFp,
      receiptId: bundle?.dual_tsa_anchor?.sillok_receipt_id || "—",
      authorities: (bundle?.dual_tsa_anchor?.rfc3161_authorities || []).join(" + "),
      rows,
      failures,
    };
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function clearChildren(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeChip(text, stateClass) {
    const span = document.createElement("span");
    span.className = "cv-chip " + stateClass;
    span.textContent = text;
    return span;
  }

  function applyStaticCopy() {
    const t = COPY[currentLang];
    document.querySelectorAll("[data-cv-i18n]").forEach((node) => {
      const key = node.getAttribute("data-cv-i18n");
      if (key && Object.prototype.hasOwnProperty.call(t, key)) {
        node.textContent = t[key];
      }
    });
    const toggle = document.getElementById("cvLangToggle");
    if (toggle && toggle.tagName === "BUTTON") {
      toggle.textContent = t.toggleBtn;
    }
  }

  const DSI_OVERCLAIM_RE = /\b(FDA\s+Cleared|FDA\s+Approved|CE\s+Marked|HIPAA\s+Exempt|HIPAA\s+Compliant|eIDAS\s+Qualified|ONC\s+Certified|No\s+BAA\s+Required|Court-Proof|Tamper-Proof)\b/i;

  async function computeRfc6962RootHex(leafHexes) {
    const leaves = leafHexes.map((h) => hexToBytes(h));
    async function rec(arr) {
      const n = arr.length;
      if (n === 0) return sha256Bytes(new Uint8Array(0));
      if (n === 1) return arr[0];
      let k = 1;
      while ((k << 1) < n) k <<= 1;
      const left = await rec(arr.slice(0, k));
      const right = await rec(arr.slice(k));
      return nodeHashBytes(left, right);
    }
    return bytesToHex(await rec(leaves));
  }

  async function evaluateDsiBundle(bundle) {
    const failures = [];
    const rawStr = JSON.stringify(bundle);
    if (bundle.contains_phi !== false) failures.push("PHI boundary violated (contains_phi !== false)");
    if (bundle.attestation_mode !== "SELF_ATTESTED_SYNTHETIC_REFERENCE_EXEMPLAR") {
      failures.push("Missing SELF_ATTESTED_SYNTHETIC_REFERENCE_EXEMPLAR label");
    }
    if (bundle.mapping_is_compliance !== false) failures.push("mapping_is_compliance must be false");
    if (bundle.human_auditor_signature === null && bundle.is_human_approval === true) {
      failures.push("Human approval claimed without signature");
    }
    const overMatch = rawStr.match(DSI_OVERCLAIM_RE);
    if (overMatch) failures.push("Forbidden regulatory overclaim: " + overMatch[0]);

    const tracks = Array.isArray(bundle.tracks) ? bundle.tracks : [];
    const leafHexes = [];
    const rows = [];
    let leavesOkCount = 0;
    const mc = bundle.merkle_commitment || {};
    const proofs = Array.isArray(mc.proofs) ? mc.proofs : [];

    for (let i = 0; i < tracks.length; i += 1) {
      const tp = tracks[i];
      const tid = tp.track_id || ("TRACK-" + i);
      const vc = tp.verdict_counts || {};
      let rowOk = true;
      if (((vc.FAIL || 0) > 0 || (vc.HOLD || 0) > 0) && tp.headline_verdict === "PASS") {
        failures.push("HEADLINE_UPGRADE_VIOLATION:" + tid);
        rowOk = false;
      }
      if (tp.burned_holdout_reinference_executed !== false) {
        failures.push("BURNED_REINFERENCE_VIOLATION:" + tid);
        rowOk = false;
      }
      const leafHex = await computeLeafHashHex("GALENOS-DSI-ASSURANCE-LEAF-V1", tp, "\x00");
      leafHexes.push(leafHex);
      const pr = proofs[i];
      const leafMatches = Boolean(pr && pr.leaf_hash === leafHex);
      if (!leafMatches) {
        failures.push("DSI leaf hash mismatch at index " + i);
        rowOk = false;
      }
      rows.push({
        seq: i + 1,
        streamId: tid + " (" + (tp.cohort || "dry-lab") + ")",
        eventType: tp.slug || tid,
        verdict: tp.headline_verdict || "HOLD",
        summary: tp.headline_label_en || "GALENOS DSI track",
        computedLeaf: leafHex,
        rowOk,
      });
    }

    const expectedRoot = await computeRfc6962RootHex(leafHexes);
    const rootOk = expectedRoot === mc.root_hash;
    if (!rootOk) failures.push("DSI RFC 6962 Merkle root mismatch");

    for (let i = 0; i < rows.length; i += 1) {
      const pr = proofs[i];
      const incOk = Boolean(
        pr &&
          (await verifyInclusionProof({
            leafHashHex: leafHexes[i],
            leafIndex: i,
            treeSize: leafHexes.length,
            rootHashHex: expectedRoot,
            auditPathHex: pr.inclusion_proof || [],
          }))
      );
      if (!incOk) {
        failures.push("DSI inclusion proof failed at index " + i);
        rows[i].rowOk = false;
      }
      if (rows[i].rowOk && rootOk) leavesOkCount += 1;
    }

    const isKo = currentLang === "ko";
    return {
      isDsi: true,
      leavesOk: !failures.some((f) => /^DSI (leaf|inclusion)/.test(f)),
      overallOk: failures.length === 0,
      edSupported: true,
      failures,
      leavesOkCount,
      totalLeaves: rows.length,
      receiptId: "DSI-EXEMPLAR",
      computedRootStmtSha: expectedRoot,
      rootStmtOk: rootOk,
      root8Hex: mc.root_hash || "",
      root4Hex: isKo ? "해당 없음 (3트랙 DSI 예시)" : "N/A (3-track DSI exemplar)",
      consistencyOk: rootOk,
      sig4Ok: true,
      sig8Ok: true,
      keyFpOk: true,
      keyScopeOk: true,
      pubkeyFp: "SELF-ATTESTED-DRYLAB-EXEMPLAR",
      rows,
      verdictTiers: {
        integrity: failures.length === 0
          ? (isKo ? "일치 (RFC 6962 + 단조 래칫)" : "TRUE (RFC 6962 + Ratchet)")
          : (isKo ? "불일치 (위변조·정책 위반)" : "FALSE (Tamper / Policy Violation)"),
        trust: failures.length === 0
          ? (isKo ? "자체 선언 드라이랩 한정" : "SELF_ATTESTED_DRYLAB_ONLY")
          : (isKo ? "실패" : "FAILED"),
        policy: failures.length === 0
          ? (isKo ? "HOLD/FAIL 게이트 보존 확인" : "HOLD_WITH_FAIL_GATES_PRESERVED")
          : (isKo ? "실패" : "FAILED"),
        incomplete: isKo
          ? "예 (임상 승인 0건 · 외부 감사 미수행)"
          : "YES (0 clinical approvals · no 3rd-party audit)",
      },
    };
  }

  function renderVerdictTiers(res) {
    const isKo = currentLang === "ko";
    const tiers = res.verdictTiers || {
      integrity: res.overallOk
        ? (isKo ? "일치 (브라우저 RAM RFC 6962 + Ed25519)" : "TRUE (Browser RAM RFC 6962 + Ed25519)")
        : (isKo ? "불일치 (위변조·롤백 탐지)" : "FALSE (Tamper / Rollback Detected)"),
      trust: res.overallOk
        ? (isKo ? "부분 확인 (시연 키 · TSA는 CLI 검증)" : "PARTIAL (DEMO-KEY · Verify TSA via CLI)")
        : (isKo ? "실패" : "FAILED"),
      policy: res.overallOk
        ? (isKo ? "합성 무PHI 샌드박스 규칙 충족" : "SYNTHETIC_ZERO_PHI_SANDBOX")
        : (isKo ? "실패" : "FAILED"),
      incomplete: isKo
        ? "예 (CMS/X.509/ERS·외부 증인은 오프라인 검증)"
        : "YES (CMS/X.509/ERS & witness verified offline)",
    };
    const setTier = (id, text, cls) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = text;
      el.className = "cv-tier-val " + cls;
    };
    setTier("cvTierIntegrity", tiers.integrity, res.overallOk ? "ok" : "err");
    setTier("cvTierTrust", tiers.trust, res.overallOk ? "amber" : "err");
    setTier("cvTierPolicy", tiers.policy, res.overallOk ? "ok" : "err");
    setTier("cvTierIncomplete", tiers.incomplete, "amber");
  }

  function renderReport(res) {
    const t = COPY[currentLang];
    renderVerdictTiers(res);
    setText("cvMerkleVal", res.leavesOkCount + " / " + res.totalLeaves);
    setText("cvAnchorVal", res.receiptId);

    const banner = document.getElementById("cvVerdictBanner");
    const vTitle = document.getElementById("cvVerdictTitle");
    const vDetail = document.getElementById("cvVerdictDetail");
    if (banner && vTitle && vDetail) {
      if (res.overallOk && res.edSupported) {
        banner.className = "cv-verdict ok";
        vTitle.textContent = res.isDsi ? t.dsiPassTitle : t.verdictPassTitle;
        vDetail.textContent =
          (activeModeNote ? activeModeNote + " — " : "") +
          (res.isDsi ? t.dsiPassDetail(res.totalLeaves) : t.verdictPassDetail);
      } else if (res.overallOk && !res.edSupported) {
        banner.className = "cv-verdict warn";
        vTitle.textContent = t.verdictWarnTitle;
        vDetail.textContent = t.verdictPassDetail;
      } else {
        banner.className = "cv-verdict err";
        vTitle.textContent = t.verdictFailTitle;
        vDetail.textContent =
          (activeModeNote ? activeModeNote + " — " : "") + res.failures.join(" · ");
      }
    }

    const checksList = document.getElementById("cvChecksList");
    if (checksList) {
      clearChildren(checksList);
      const ruleFailures = res.failures.filter((f) => !/^DSI /.test(f));
      const items = res.isDsi ? [
        [t.dsiLeavesLbl, res.leavesOk, res.leavesOkCount + " / " + res.totalLeaves],
        [t.dsiRootLbl(res.totalLeaves), res.rootStmtOk, res.root8Hex],
        [t.dsiRulesLbl, ruleFailures.length === 0, ruleFailures.join(" · ") || t.dsiRulesOk],
      ] : [
        [t.checkRootLbl, res.rootStmtOk, res.computedRootStmtSha],
        [t.checkRoot8Lbl, res.leavesOkCount === res.totalLeaves, res.root8Hex],
        [t.checkRoot4Lbl, res.consistencyOk, res.root4Hex],
        [
          t.checkConsLbl,
          res.consistencyOk,
          res.consistencyOk ? "SUBPROOF(4, 8) = OK" : "SUBPROOF(4, 8) = MISMATCH",
        ],
        [
          t.checkSigLbl,
          res.edSupported ? Boolean(res.sig4Ok && res.sig8Ok && res.keyFpOk && res.keyScopeOk) : res.keyFpOk,
          "DEMO-KEY-NOT-FOR-PRODUCTION · fp " + res.pubkeyFp.slice(0, 24) + "…",
        ],
      ];
      for (const [label, okState, detail] of items) {
        const li = document.createElement("li");
        li.className = "cv-check-item";
        const top = document.createElement("div");
        top.className = "cv-check-head";
        const lbl = document.createElement("span");
        lbl.className = "cv-check-lbl";
        lbl.textContent = label;
        top.appendChild(lbl);
        top.appendChild(makeChip(okState ? t.passChip : t.failChip, okState ? "ok" : "err"));
        const code = document.createElement("code");
        code.className = "cv-hash";
        code.textContent = detail;
        li.appendChild(top);
        li.appendChild(code);
        checksList.appendChild(li);
      }
    }

    const tbody = document.getElementById("cvEventsBody");
    if (tbody) {
      clearChildren(tbody);
      for (const row of res.rows) {
        const tr = document.createElement("tr");
        if (!row.rowOk) tr.className = "cv-row-err";

        const tdSeq = document.createElement("td");
        tdSeq.className = "cv-mono";
        tdSeq.textContent = "#" + row.seq;

        const tdStream = document.createElement("td");
        const stStrong = document.createElement("strong");
        stStrong.className = "cv-event-type";
        stStrong.textContent = row.eventType;
        const stSub = document.createElement("div");
        stSub.className = "cv-event-sum";
        stSub.textContent = row.streamId + " — " + row.summary;
        tdStream.appendChild(stStrong);
        tdStream.appendChild(stSub);

        const tdGate = document.createElement("td");
        tdGate.appendChild(
          makeChip(row.verdict, row.verdict === "HOLD" ? "amber" : row.verdict === "PASS" ? "ok" : "err")
        );

        const tdLeaf = document.createElement("td");
        const leafCode = document.createElement("code");
        leafCode.className = "cv-hash";
        leafCode.textContent = row.computedLeaf;
        tdLeaf.appendChild(leafCode);

        const tdProof = document.createElement("td");
        tdProof.appendChild(makeChip(row.rowOk ? t.passChip : t.failChip, row.rowOk ? "ok" : "err"));

        tr.appendChild(tdSeq);
        tr.appendChild(tdStream);
        tr.appendChild(tdGate);
        tr.appendChild(tdLeaf);
        tr.appendChild(tdProof);
        tbody.appendChild(tr);
      }
    }
  }

  async function runAndRender() {
    applyStaticCopy();
    try {
      const res =
        activeBundle && activeBundle.schema === "galenos-dsi-assurance-evidence/v1"
          ? await evaluateDsiBundle(activeBundle)
          : await evaluateBundle(activeBundle);
      renderReport(res);
    } catch (err) {
      const banner = document.getElementById("cvVerdictBanner");
      const vTitle = document.getElementById("cvVerdictTitle");
      const vDetail = document.getElementById("cvVerdictDetail");
      if (banner && vTitle && vDetail) {
        banner.className = "cv-verdict err";
        vTitle.textContent = COPY[currentLang].verdictFailTitle;
        vDetail.textContent = COPY[currentLang].checkFileErr + String(err?.message || err);
      }
    }
  }

  function wireControls() {
    const btnClean = document.getElementById("btnVerifyClean");
    if (btnClean) {
      btnClean.addEventListener("click", () => {
        activeBundle = deepClone(EMBEDDED_BUNDLE);
        activeModeNote = "";
        runAndRender();
      });
    }

    const btnTamperEcg = document.getElementById("btnTamperEcg");
    if (btnTamperEcg) {
      btnTamperEcg.addEventListener("click", () => {
        activeBundle = deepClone(EMBEDDED_BUNDLE);
        const ev5 = activeBundle.events.find((e) => e.seq === 5);
        if (ev5) {
          ev5.verdict = "PASS";
          ev5.summary = "[TAMPERED AFTER SEAL] 10s Lead-I MI rule-out HOLD silently changed to PASS.";
        }
        activeModeNote =
          currentLang === "ko"
            ? "모의 공격 주입: 순번 #5 심전도 게이트 판정을 HOLD에서 PASS로 1필드 사후 변조"
            : "Simulated attack: Event #5 (10s Lead-I ECG gate) modified from HOLD to PASS after sealing";
        runAndRender();
      });
    }

    const btnRollback = document.getElementById("btnTamperRollback");
    if (btnRollback) {
      btnRollback.addEventListener("click", () => {
        activeBundle = deepClone(EMBEDDED_BUNDLE);
        activeBundle.root_statement.checkpoint_4.body.root_hash =
          "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        activeModeNote =
          currentLang === "ko"
            ? "모의 공격 주입: 선행 체크포인트(#1, 크기 4) 루트를 교체해 이중 원장(split-view) 롤백 시도"
            : "Simulated attack: Replaced prior checkpoint_4 root hash to attempt split-view history rollback";
        runAndRender();
      });
    }

    const fileInput = document.getElementById("cvFileInput");
    if (fileInput) {
      fileInput.addEventListener("change", () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
          try {
            const parsed = JSON.parse(String(reader.result || ""));
            if (parsed?.schema === "SILLOK-CLINICAL-SANDBOX-PROOF-V1" && parsed.event && parsed.inclusion_proof) {
              activeBundle = {
                schema: "TESTIED-CLINICAL-SANDBOX-V1",
                root_statement_sha256: EMBEDDED_BUNDLE.root_statement_sha256,
                dual_tsa_anchor: parsed.dual_tsa_anchor || EMBEDDED_BUNDLE.dual_tsa_anchor,
                root_statement: {
                  schema: "TESTIED-CLINICAL-SANDBOX-ROOT-V1",
                  environment: "SYNTHETIC_SANDBOX",
                  contains_phi: false,
                  production_phi_records: 0,
                  leaf_domain: parsed.leaf_domain,
                  checkpoint_signature_domain: parsed.checkpoint_signature_domain,
                  signing_key: parsed.signing_key,
                  checkpoint_4: parsed.checkpoint_4,
                  checkpoint_8: parsed.checkpoint_8,
                  consistency_proof_4_to_8: parsed.consistency_proof_4_to_8,
                },
                events: [parsed.event],
                inclusion_proofs: [parsed.inclusion_proof],
              };
            } else {
              activeBundle = parsed;
            }
            activeModeNote = COPY[currentLang].checkFileLoaded + file.name;
            runAndRender();
          } catch (err) {
            const banner = document.getElementById("cvVerdictBanner");
            const vTitle = document.getElementById("cvVerdictTitle");
            const vDetail = document.getElementById("cvVerdictDetail");
            if (banner && vTitle && vDetail) {
              banner.className = "cv-verdict err";
              vTitle.textContent = COPY[currentLang].verdictFailTitle;
              vDetail.textContent = COPY[currentLang].checkFileErr + String(err?.message || err);
            }
          }
        };
        reader.readAsText(file, "utf-8");
      });
    }

    const langBtn = document.getElementById("cvLangToggle");
    if (langBtn && langBtn.tagName === "BUTTON") {
      langBtn.addEventListener("click", () => {
        currentLang = currentLang === "en" ? "ko" : "en";
        document.documentElement.lang = currentLang;
        runAndRender();
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireControls();
    runAndRender();
  });
})();
