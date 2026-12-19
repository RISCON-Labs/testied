-- Testied Cost-Only Compute Sponsorship Closed-Loop Schema Rev 4 (Cloudflare D1 / SQLite)
-- Zero private dividend, zero commercial billing: AI orchestration cost + compute cost only.
-- Small hospitals (<= 300 beds) substitute a tertiary-hospital sponsorship request & recommendation letter.
-- Rev 4 security hardening:
--   - R4-01: Strict 1:1 DKIM signature binding + positive Subject whitelist + clean copy templates
--   - R4-02: Exclusive single-owner `CLAIMED -> SEALING` transition (`seal_lease_token`) + non-orphaning
--            receipt commit across `breaker_epoch` changes + `WAITLIST_VELOCITY_CAP` non-looping guard
--   - R4-03: Per-item `audit_emitted` tracking + `audit_checkpoints.backfill_cursor_seq` + rate_limits pruning
--   - R4-04: Multi-tranche `PARTIALLY_CREDITED` grant accounting (`grant_credit_tranches`, `last_tranche_id`)
--            with zero-side-effect 409 conflict guarantee + single-SQL pool & grant invariant verification
--   - R4-05: Token-authenticated grant dispatch release/resolve + `grant_batch_amendments` for withdrawn cases
--   - R4-07: Keyed-HMAC `idempotency_key_hash` (erased on withdrawal) + conditional draft insert
--   - R4-08: Explicit `institution_id` on `trusted_hospital_domains` for multi-domain self-endorsement blocking

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS compute_pool (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  initial_staked_units INTEGER NOT NULL DEFAULT 500 CHECK (initial_staked_units >= 0),
  staked_units INTEGER NOT NULL CHECK (staked_units >= 0),
  allocated_units INTEGER NOT NULL DEFAULT 0 CHECK (allocated_units >= 0 AND allocated_units <= staked_units),
  reserved_units INTEGER NOT NULL DEFAULT 0 CHECK (reserved_units >= 0 AND allocated_units + reserved_units <= staked_units),
  safety_floor_units INTEGER NOT NULL DEFAULT 100 CHECK (safety_floor_units >= 0),
  max_single_auto_units INTEGER NOT NULL DEFAULT 100 CHECK (max_single_auto_units >= 1),
  max_domain_30d_units INTEGER NOT NULL DEFAULT 150 CHECK (max_domain_30d_units >= 1),
  max_24h_draw_pct INTEGER NOT NULL DEFAULT 40 CHECK (max_24h_draw_pct >= 1 AND max_24h_draw_pct <= 100),
  max_7d_draw_pct INTEGER NOT NULL DEFAULT 60 CHECK (max_7d_draw_pct >= 1 AND max_7d_draw_pct <= 100),
  unit_ai_orch_krw INTEGER NOT NULL CHECK (unit_ai_orch_krw >= 0),
  unit_compute_krw INTEGER NOT NULL CHECK (unit_compute_krw >= 0),
  delivery_room_unit_factor INTEGER NOT NULL DEFAULT 10 CHECK (delivery_room_unit_factor >= 1),
  pool_source_code TEXT NOT NULL CHECK (pool_source_code IN (
    'SELF_STAKED_INITIAL',
    'FOUNDER_TOPUP',
    'COMPUTE_GRANT_CREDITED',
    'POOL_ADJUSTMENT'
  )),
  circuit_breaker_open INTEGER NOT NULL DEFAULT 0 CHECK (circuit_breaker_open IN (0, 1)),
  circuit_breaker_reason TEXT NOT NULL DEFAULT '' CHECK (circuit_breaker_reason IN (
    '',
    'FOUNDER_MANUAL_HOLD',
    'FOUNDER_MANUAL_RESUME',
    'AUDIT_ANOMALY_AUTO_TRIP_24H_RATE',
    'AUDIT_ANOMALY_AUTO_TRIP_7D_RATE',
    'AUDIT_ANOMALY_AUTO_TRIP_SAFETY_FLOOR',
    'AUDIT_ANOMALY_POOL_DRIFT',
    'AUDIT_ANOMALY_CHAIN_BROKEN'
  )),
  breaker_epoch INTEGER NOT NULL DEFAULT 0 CHECK (breaker_epoch >= 0),
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO compute_pool (
  id, initial_staked_units, staked_units, allocated_units, reserved_units,
  safety_floor_units, max_single_auto_units, max_domain_30d_units,
  max_24h_draw_pct, max_7d_draw_pct, unit_ai_orch_krw, unit_compute_krw,
  delivery_room_unit_factor, pool_source_code, circuit_breaker_open,
  circuit_breaker_reason, breaker_epoch, updated_at
) VALUES (
  1, 500, 500, 0, 0,
  100, 100, 150,
  40, 60, 3200, 2800,
  10, 'SELF_STAKED_INITIAL', 0,
  '', 0, '2026-12-09T00:00:00Z'
);

-- Tier A pre-verified tertiary & university hospital email domain registry.
-- Listing a public institutional domain enables DKIM auto-eligibility only; it does NOT imply partnership, endorsement, or deployment.
-- Rev 4: `institution_id` links multi-domain hospital systems to prevent cross-domain self-endorsement.
CREATE TABLE IF NOT EXISTS trusted_hospital_domains (
  domain TEXT PRIMARY KEY,
  institution_id TEXT NOT NULL DEFAULT '',
  institution_label TEXT NOT NULL,
  country_code TEXT NOT NULL DEFAULT 'KR',
  tier TEXT NOT NULL CHECK (tier IN ('TERTIARY_REGISTRY', 'PUBLIC_HOSPITAL_REGISTRY')),
  allow_self_staked_pool INTEGER NOT NULL DEFAULT 1 CHECK (allow_self_staked_pool IN (0, 1)),
  allow_endorse INTEGER NOT NULL DEFAULT 1 CHECK (allow_endorse IN (0, 1)),
  allow_subdomains INTEGER NOT NULL DEFAULT 0 CHECK (allow_subdomains IN (0, 1)),
  verified_by TEXT NOT NULL DEFAULT 'seed_registry',
  created_at TEXT NOT NULL
);

INSERT OR IGNORE INTO trusted_hospital_domains (domain, institution_id, institution_label, country_code, tier, allow_self_staked_pool, allow_endorse, allow_subdomains, verified_by, created_at) VALUES
  ('snuh.org', 'KR-SNUH', 'Seoul National University Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('snubh.org', 'KR-SNUH', 'Seoul National University Bundang Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('amc.seoul.kr', 'KR-AMC', 'Asan Medical Center', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('yuhs.ac', 'KR-YUHS', 'Yonsei University Health System (Severance)', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('samsunghospital.com', 'KR-SMC', 'Samsung Medical Center', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('cmcseoul.or.kr', 'KR-CMC', 'Seoul St. Mary''s Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('pnuh.or.kr', 'KR-PNUH', 'Pusan National University Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('knuh.kr', 'KR-KNUH', 'Kyungpook National University Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('cnuh.com', 'KR-CNUH', 'Chonnam National University Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('kumc.or.kr', 'KR-KUMC', 'Korea University Medical Center', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('khmc.or.kr', 'KR-KHMC', 'Kyung Hee University Medical Center', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('eumc.ac.kr', 'KR-EUMC', 'Ewha Womans University Medical Center', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('schmc.ac.kr', 'KR-SCHMC', 'Soonchunhyang University Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('gilhospital.com', 'KR-GIL', 'Gachon University Gil Medical Center', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('ajoumc.or.kr', 'KR-AJOUMC', 'Ajou University Hospital', 'KR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('ncc.re.kr', 'KR-NCC', 'National Cancer Center Korea', 'KR', 'PUBLIC_HOSPITAL_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('nhimc.or.kr', 'KR-NHIMC', 'NHIS Ilsan Hospital', 'KR', 'PUBLIC_HOSPITAL_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('mayo.edu', 'US-MAYO', 'Mayo Clinic', 'US', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('massgeneral.org', 'US-MGB', 'Massachusetts General Hospital', 'US', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('clevelandclinic.org', 'US-CCF', 'Cleveland Clinic', 'US', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('jhmi.edu', 'US-JHM', 'Johns Hopkins Medicine', 'US', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('stanfordhealthcare.org', 'US-STANFORD', 'Stanford Health Care', 'US', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('uclahealth.org', 'US-UCLA', 'UCLA Health', 'US', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('charite.de', 'DE-CHARITE', 'Charite - Universitatsmedizin Berlin', 'DE', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('aphp.fr', 'FR-APHP', 'Assistance Publique - Hopitaux de Paris', 'FR', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('h.u-tokyo.ac.jp', 'JP-UTOKYO', 'The University of Tokyo Hospital', 'JP', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('pumch.cn', 'CN-PUMCH', 'Peking Union Medical College Hospital', 'CN', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z'),
  ('hospitalclinic.org', 'ES-HCLINIC', 'Hospital Clinic de Barcelona', 'ES', 'TERTIARY_REGISTRY', 1, 1, 0, 'seed_registry', '2026-12-09T00:00:00Z');

CREATE TABLE IF NOT EXISTS compute_grant_batches (
  batch_id TEXT PRIMARY KEY,
  target_institution TEXT NOT NULL CHECK (target_institution IN (
    'AWS_HEALTHCARE_CREDITS',
    'AZURE_RESEARCH_HEALTH',
    'GCP_RESEARCH_CREDITS',
    'NIPA_KOREA_PUBLIC_COMPUTE'
  )),
  total_waitlisted_cases INTEGER NOT NULL CHECK (total_waitlisted_cases >= 1),
  total_requested_units INTEGER NOT NULL CHECK (total_requested_units >= 1),
  credited_units INTEGER NOT NULL DEFAULT 0 CHECK (credited_units >= 0 AND credited_units <= total_requested_units),
  total_estimated_monthly_krw INTEGER NOT NULL CHECK (total_estimated_monthly_krw >= 0),
  endorsed_small_hospitals INTEGER NOT NULL DEFAULT 0 CHECK (endorsed_small_hospitals >= 0),
  sillok_receipt_ids_json TEXT NOT NULL,
  packet_sha256 TEXT NOT NULL UNIQUE,
  packet_json TEXT NOT NULL,
  dispatch_status TEXT NOT NULL CHECK (dispatch_status IN (
    'QUEUED',
    'DISPATCHING',
    'DISPATCH_UNCERTAIN',
    'DISPATCHED',
    'PARTIALLY_CREDITED',
    'APPROVED_CREDITED',
    'SUPERSEDED',
    'DEFERRED',
    'FAILED_RETRY_EXHAUSTED',
    'FAILED'
  )),
  dispatch_channel TEXT NOT NULL DEFAULT 'portal_packet',
  dispatch_owner TEXT NOT NULL DEFAULT '',
  dispatch_lease_token TEXT NOT NULL DEFAULT '',
  dispatch_lease_until TEXT,
  dispatch_attempts INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_attempts >= 0),
  breaker_epoch INTEGER NOT NULL DEFAULT 0 CHECK (breaker_epoch >= 0),
  last_tranche_id TEXT NOT NULL DEFAULT '',
  dispatch_receipt TEXT NOT NULL DEFAULT '',
  dispatched_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Ledger of all pool top-ups (tranche_ref UNIQUE guarantees idempotent single-execution even across multi-tranche grants)
CREATE TABLE IF NOT EXISTS pool_topups (
  topup_id TEXT PRIMARY KEY,
  grant_batch_id TEXT REFERENCES compute_grant_batches(batch_id),
  tranche_ref TEXT UNIQUE,
  units INTEGER NOT NULL CHECK (units >= 1),
  source_code TEXT NOT NULL CHECK (source_code IN (
    'FOUNDER_TOPUP',
    'COMPUTE_GRANT_CREDITED',
    'POOL_ADJUSTMENT'
  )),
  created_at TEXT NOT NULL
);

-- Individual grant credit tranches enabling multi-tranche partial funding without stranding remaining demand
CREATE TABLE IF NOT EXISTS grant_credit_tranches (
  tranche_id TEXT PRIMARY KEY,
  grant_batch_id TEXT NOT NULL REFERENCES compute_grant_batches(batch_id),
  tranche_ref TEXT NOT NULL UNIQUE,
  units INTEGER NOT NULL CHECK (units >= 1),
  source_code TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Aggregate externally approved grant credits per batch (partial credit NEVER unlocks self-staked safety floor)
CREATE TABLE IF NOT EXISTS grant_credits (
  grant_batch_id TEXT PRIMARY KEY REFERENCES compute_grant_batches(batch_id),
  credited_units INTEGER NOT NULL CHECK (credited_units >= 1),
  remaining_units INTEGER NOT NULL CHECK (remaining_units >= 0 AND remaining_units <= credited_units),
  source_code TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intake_cases (
  case_id TEXT PRIMARY KEY,
  track TEXT NOT NULL CHECK (track IN (
    'ward_pledge',
    'delivery_pledge',
    'small_hospital_referral',
    'tertiary_sponsor'
  )),
  status TEXT NOT NULL CHECK (status IN (
    'AWAITING_EMAIL_VERIFY',
    'EMAIL_VERIFIED',
    'AWAITING_ENDORSEMENT',
    'ENDORSEMENT_PENDING_EMAIL_VERIFY',
    'ENDORSEMENT_VERIFIED',
    'PENDING_DOMAIN_VERIFY',
    'SILLOK_SEALED',
    'PLEDGE_CONVERGED',
    'POOL_ALLOCATED',
    'WAITLISTED',
    'COMPUTE_GRANT_REQUESTED',
    'AUDIT_HOLD',
    'WITHDRAWN'
  )),
  hospital_name TEXT NOT NULL,
  hospital_tier TEXT NOT NULL CHECK (hospital_tier IN (
    'tertiary',
    'general',
    'ltc',
    'clinic',
    'small_hospital'
  )),
  country_code TEXT NOT NULL DEFAULT 'KR',
  bed_count INTEGER NOT NULL CHECK (bed_count >= 0 AND bed_count <= 20000),
  delivery_room_count INTEGER NOT NULL DEFAULT 0 CHECK (delivery_room_count >= 0 AND delivery_room_count <= 500),
  requested_units INTEGER NOT NULL CHECK (requested_units >= 1 AND requested_units <= 25000),
  estimated_ai_orch_krw INTEGER NOT NULL CHECK (estimated_ai_orch_krw >= 0),
  estimated_compute_krw INTEGER NOT NULL CHECK (estimated_compute_krw >= 0),
  contact_department TEXT NOT NULL,
  contact_name TEXT NOT NULL,
  contact_email TEXT NOT NULL,
  contact_domain TEXT NOT NULL,
  contact_email_hash TEXT NOT NULL,
  domain_trust_tier TEXT NOT NULL CHECK (domain_trust_tier IN ('TIER_A_REGISTRY', 'TIER_B_UNREGISTERED')),
  authorizing_domain TEXT NOT NULL DEFAULT '',
  contact_verified_at TEXT,
  verify_challenge_hash TEXT,
  verify_challenge_expires_at TEXT,
  verify_challenge_used INTEGER NOT NULL DEFAULT 0 CHECK (verify_challenge_used IN (0, 1)),
  target_tertiary_hospital TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  no_private_dividend_ack INTEGER NOT NULL CHECK (no_private_dividend_ack = 1),
  privacy_notice_ack INTEGER NOT NULL CHECK (privacy_notice_ack = 1),
  lang TEXT NOT NULL DEFAULT 'ko',
  commitment_sha256 TEXT NOT NULL UNIQUE,
  status_token_hash TEXT NOT NULL,
  endorsement_challenge_hash TEXT,
  endorsement_challenge_expires_at TEXT,
  endorsement_challenge_used INTEGER NOT NULL DEFAULT 0 CHECK (endorsement_challenge_used IN (0, 1)),
  ai_reply_mode TEXT NOT NULL DEFAULT '',
  ai_reply_model TEXT NOT NULL DEFAULT '',
  ai_reply_text TEXT NOT NULL DEFAULT '',
  ai_reply_sha256 TEXT NOT NULL DEFAULT '',
  sillok_receipt_id TEXT,
  sillok_manifest_sha256 TEXT,
  sillok_sealed_at TEXT,
  pledge_converged_at TEXT,
  allocated_units INTEGER NOT NULL DEFAULT 0 CHECK (allocated_units >= 0),
  waitlist_seq INTEGER UNIQUE,
  compute_grant_batch_id TEXT REFERENCES compute_grant_batches(batch_id),
  audit_hold_code TEXT NOT NULL DEFAULT '',
  withdraw_redacted_at TEXT,
  idempotency_key_hash TEXT UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_intake_cases_status ON intake_cases(status);
CREATE INDEX IF NOT EXISTS idx_intake_cases_waitlist ON intake_cases(waitlist_seq);
CREATE INDEX IF NOT EXISTS idx_intake_cases_email_hash ON intake_cases(contact_email_hash);
CREATE INDEX IF NOT EXISTS idx_intake_cases_domain ON intake_cases(authorizing_domain);

-- Amendment notices linked to already-DISPATCHED grant packets when a participating case is withdrawn
CREATE TABLE IF NOT EXISTS grant_batch_amendments (
  amendment_id TEXT PRIMARY KEY,
  grant_batch_id TEXT NOT NULL REFERENCES compute_grant_batches(batch_id),
  case_id TEXT NOT NULL REFERENCES intake_cases(case_id),
  amendment_type TEXT NOT NULL CHECK (amendment_type IN ('CASE_WITHDRAWN', 'BATCH_COUNT_CHANGED_IN_FLIGHT')),
  status TEXT NOT NULL DEFAULT 'PENDING_NOTIFY' CHECK (status IN ('PENDING_NOTIFY', 'NOTIFIED')),
  created_at TEXT NOT NULL,
  notified_at TEXT
);

CREATE TABLE IF NOT EXISTS endorsements (
  endorsement_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL UNIQUE REFERENCES intake_cases(case_id),
  tertiary_hospital_name TEXT NOT NULL,
  endorser_department TEXT NOT NULL,
  endorser_role TEXT NOT NULL,
  endorser_name TEXT NOT NULL,
  endorser_email TEXT NOT NULL,
  endorser_domain TEXT NOT NULL,
  endorser_email_hash TEXT NOT NULL,
  endorser_domain_tier TEXT NOT NULL CHECK (endorser_domain_tier IN ('TIER_A_REGISTRY', 'TIER_B_UNREGISTERED')),
  email_verified_at TEXT,
  dkim_domain TEXT NOT NULL DEFAULT '',
  dkim_body_sha256 TEXT NOT NULL DEFAULT '',
  co_sponsor_pledge INTEGER NOT NULL DEFAULT 0 CHECK (co_sponsor_pledge IN (0, 1)),
  co_sponsor_units INTEGER NOT NULL DEFAULT 0 CHECK (co_sponsor_units >= 0 AND co_sponsor_units <= 25000),
  recommendation_text TEXT NOT NULL,
  letter_file_sha256 TEXT NOT NULL DEFAULT '',
  endorsement_sha256 TEXT NOT NULL UNIQUE,
  sillok_receipt_id TEXT,
  sillok_sealed_at TEXT,
  ai_reply_mode TEXT NOT NULL DEFAULT '',
  ai_reply_text TEXT NOT NULL DEFAULT '',
  withdraw_redacted_at TEXT,
  created_at TEXT NOT NULL
);

-- Unverified web endorsement drafts awaiting DKIM/DMARC signed confirmation referencing `draft_sha256`.
CREATE TABLE IF NOT EXISTS endorsement_drafts (
  draft_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES intake_cases(case_id),
  tertiary_hospital_name TEXT NOT NULL,
  endorser_department TEXT NOT NULL,
  endorser_role TEXT NOT NULL,
  endorser_name TEXT NOT NULL,
  endorser_email TEXT NOT NULL,
  endorser_domain TEXT NOT NULL,
  endorser_email_hash TEXT NOT NULL,
  co_sponsor_pledge INTEGER NOT NULL DEFAULT 0 CHECK (co_sponsor_pledge IN (0, 1)),
  co_sponsor_units INTEGER NOT NULL DEFAULT 0 CHECK (co_sponsor_units >= 0 AND co_sponsor_units <= 25000),
  recommendation_text TEXT NOT NULL,
  letter_file_sha256 TEXT NOT NULL DEFAULT '',
  draft_sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_endorsement_drafts_case ON endorsement_drafts(case_id, endorser_email_hash);

-- Atomic waitlist sequence generator
CREATE TABLE IF NOT EXISTS waitlist_queue (
  waitlist_seq INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL UNIQUE REFERENCES intake_cases(case_id),
  created_at TEXT NOT NULL
);

-- Allocation ledger separating SELF_STAKED draws from externally funded GRANT_CREDIT draws
CREATE TABLE IF NOT EXISTS pool_allocations (
  allocation_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL UNIQUE REFERENCES intake_cases(case_id),
  authorizing_domain TEXT NOT NULL,
  units INTEGER NOT NULL CHECK (units >= 1),
  credit_source TEXT NOT NULL DEFAULT 'SELF_STAKED' CHECK (credit_source IN ('SELF_STAKED', 'GRANT_CREDIT')),
  grant_batch_id TEXT REFERENCES compute_grant_batches(batch_id),
  created_at TEXT NOT NULL,
  released_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_pool_allocations_created ON pool_allocations(created_at);
CREATE INDEX IF NOT EXISTS idx_pool_allocations_domain ON pool_allocations(authorizing_domain, created_at);

-- Immutable Sillok seal batches: partial UNIQUE index enforces at most ONE active CLAIMED/SEALING/COMMITTING batch
CREATE TABLE IF NOT EXISTS seal_batches (
  seal_batch_id TEXT PRIMARY KEY,
  active_slot INTEGER NOT NULL DEFAULT 1 CHECK (active_slot = 1),
  status TEXT NOT NULL CHECK (status IN ('CLAIMED', 'SEALING', 'COMMITTING', 'SEALED', 'EXPIRED')),
  breaker_epoch INTEGER NOT NULL DEFAULT 0 CHECK (breaker_epoch >= 0),
  seal_owner TEXT NOT NULL DEFAULT '',
  seal_lease_token TEXT NOT NULL DEFAULT '',
  sealing_started_at TEXT,
  case_ids_json TEXT NOT NULL,
  item_snapshot_json TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL UNIQUE,
  audit_chain_head TEXT NOT NULL,
  audit_last_seq INTEGER NOT NULL CHECK (audit_last_seq >= 0),
  audit_event_count INTEGER NOT NULL CHECK (audit_event_count >= 0),
  post_commit_audit_seq INTEGER,
  post_commit_audit_hash TEXT,
  sillok_receipt_id TEXT UNIQUE,
  lease_until TEXT NOT NULL,
  claimed_at TEXT NOT NULL,
  sealed_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_seal_batches_single_active
  ON seal_batches(active_slot)
  WHERE status IN ('CLAIMED', 'SEALING', 'COMMITTING');

-- Per-item commit & audit-emission log so mid-batch failures NEVER orphan cases or drop SILLOK_SEALED events
CREATE TABLE IF NOT EXISTS seal_batch_items (
  seal_batch_id TEXT NOT NULL REFERENCES seal_batches(seal_batch_id),
  case_id TEXT NOT NULL REFERENCES intake_cases(case_id),
  endorsement_id TEXT,
  seal_case INTEGER NOT NULL DEFAULT 1 CHECK (seal_case IN (0, 1)),
  seal_endorsement INTEGER NOT NULL DEFAULT 0 CHECK (seal_endorsement IN (0, 1)),
  audit_emitted INTEGER NOT NULL DEFAULT 0 CHECK (audit_emitted IN (0, 1)),
  committed_at TEXT,
  PRIMARY KEY (seal_batch_id, case_id)
);

-- Explicit sequential PRIMARY KEY + prev_hash UNIQUE for strict hash-chain integrity
CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY CHECK (seq >= 1),
  event_type TEXT NOT NULL,
  case_id TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL UNIQUE,
  event_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

-- Persistent verified checkpoint + rotating historical backfill cursor
CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  verified_seq INTEGER NOT NULL DEFAULT 0 CHECK (verified_seq >= 0),
  verified_hash TEXT NOT NULL,
  backfill_cursor_seq INTEGER NOT NULL DEFAULT 0 CHECK (backfill_cursor_seq >= 0),
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO audit_checkpoints (id, verified_seq, verified_hash, backfill_cursor_seq, updated_at)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000', 0, '2026-12-09T00:00:00Z');

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
  updated_at TEXT NOT NULL
);
