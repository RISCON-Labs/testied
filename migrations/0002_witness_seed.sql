-- Testied v0.3.0.0 Live C2SP Seed Witness State Table (Cloudflare D1)
-- Tracks public Merkle checkpoint roots only (0 PHI, 0 plaintext clinical data).
-- Honestly operates as a single-operator seed node until >=3 external partner institutions join.

CREATE TABLE IF NOT EXISTS witness_seed_heads (
  origin TEXT PRIMARY KEY,
  tree_size INTEGER NOT NULL CHECK (tree_size >= 0),
  root_hash_hex TEXT NOT NULL,
  cosignature_line TEXT NOT NULL,
  updated_at_utc TEXT NOT NULL,
  bitcoin_anchor_height INTEGER,
  bitcoin_anchor_hash TEXT
);

INSERT OR IGNORE INTO witness_seed_heads (
  origin,
  tree_size,
  root_hash_hex,
  cosignature_line,
  updated_at_utc,
  bitcoin_anchor_height,
  bitcoin_anchor_hash
) VALUES (
  'testied.risconlabs.com/drylab-seed/v0.3',
  1,
  'aca48d49f10bbc8f3ce39f41bdfb8546b28b91eebaf5cc59a304dad03d38992c',
  'SEED_ANCHORED_TO_BITCOIN_MAINNET_981148_PENDING_EXTERNAL_PEER_QUORUM',
  '2026-12-23T03:00:00Z',
  981148,
  '0000000000000000000149272081ebdf1cfa87d74fc87c239035beae04617b00'
);
