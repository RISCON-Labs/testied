# Testied Partner `C2SP tlog-witness` 5-Minute Turnkey Kit

Run an administratively independent **`c2sp.org/tlog-witness`** peer cosigner node with full **RFC 6962 §2.1.2 Merkle consistency proof verification** and SQLite WAL persistence — zero PHI ever enters this node (only 32-byte Merkle tree roots and tree sizes).

## Wire Compatibility
- Speaks standard `c2sp.org/tlog-witness` (`POST /add-checkpoint`: `old <size>` + base64 consistency proof lines + signed checkpoint note).
- Returns `200 OK` with `c2sp.org/tlog-cosignature` (`— <witness_name> <base64>`), `409 Conflict` with `Content-Type: text/x.tlog.size` (`<persisted_size>\n`), `422` on invalid RFC 6962 consistency proof, and `403` on untrusted origin / invalid log signature.
- Wire-compatible with `Transparency.dev OmniWitness` deployments.

## Quick Start (Docker Compose)
```bash
WITNESS_SLOT_ID=amc-witness-01 \
WITNESS_NAME=witness.amc.example/testied \
WITNESS_ORG="Partner AMC Security" \
docker compose -f deploy/witness/docker-compose.witness.yml up -d
```

## Verify Endpoint & Retrieve Witness `vkey`
```bash
curl -s http://127.0.0.1:8787/healthz
curl -s http://127.0.0.1:8787/vkey
```

Publish your `/vkey` string in your institution's public trust channel to join a `3-of-4` peer witness quorum.
