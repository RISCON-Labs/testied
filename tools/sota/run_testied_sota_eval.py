#!/usr/bin/env python3
"""Testied SOTA Benchmark, Multi-Seed Readiness & Single-Shot Holdout Evaluator (v3).

Evaluates Testied's C11 ZIP-215 Pippenger-Batched RFC 6962 + RFC 8032 Clinical Audit
Verifier (`tools/sota/testied_fast_verifier.c`) against THREE strong compiled baselines:
  1. `go_batch` : Upstream `github.com/hdevalence/ed25519consensus v0.2.0` + `filippo.io/edwards25519 v1.2.0` (GOMAXPROCS=1)
  2. `go`       : Go 1.27.3 stdlib `crypto/sha256` + `crypto/ed25519` (GOMAXPROCS=1)
  3. `openssl`  : C11 + OpenSSL 4.1.0 `-O3` with open-addressed hash-map `EVP_PKEY` cache

Tests 17 adversarial fault classes (3x repeated each for CSPRNG determinism) + 2 genuinely
re-signed ZIP-215 torsion conformance blocks (candidate vs upstream `ed25519consensus`),
gates OS `RUSAGE_CHILDREN` cross-check, and runs whole-seed cluster bootstrap readiness.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import resource
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SOTA_DIR = Path(__file__).resolve().parent
BIN_DIR = SOTA_DIR / "bin"

P_ED25519 = 2**255 - 19
L_ED25519 = 2**252 + 27742317777372353535851937790883648493
D_ED25519 = (-121665 * pow(121666, P_ED25519 - 2, P_ED25519)) % P_ED25519
SQRT_M1 = pow(2, (P_ED25519 - 1) // 4, P_ED25519)

SMALL_ORDER_ECFF7F = bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
SMALL_ORDER_0080 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080")
NONCANON_Y_GE_P = bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
NONCANON_NEG0 = bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000080")
NONCANON_ECFFFF_NEG0 = bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
OFF_CURVE_PUB = bytes.fromhex("0200000000000000000000000000000000000000000000000000000000000000")

ENGINES = ("candidate", "go_batch", "go", "openssl")

ALL_FAULTS = [
    "ADV01_SIG_S_BITFLIP",
    "ADV02_DUAL_SIG_LOWEST_INDEX",
    "ADV03_NONCANONICAL_S_GE_L",
    "ADV04_SMALL_ORDER_ECFF7F",
    "ADV05_SMALL_ORDER_0080",
    "ADV06_NONCANONICAL_PUBKEY_Y_GE_P",
    "ADV07_NONCANONICAL_PUBKEY_NEG0",
    "ADV08_NONCANONICAL_ECFFFF_NEG0",
    "ADV09_OFF_CURVE_PUBKEY",
    "ADV10_BOUNDARY_INDEX_0_SIG",
    "ADV11_BOUNDARY_LAST_INDEX_SIG",
    "ADV12_TORSIONED_R_FORGED_PAIR",
    "ADV13_MIXED_ORDER_A_FORGED",
    "ADV14_PAYLOAD_TAMPER",
    "ADV15_CHAIN_FORK",
    "ADV16_TIMESTAMP_ROLLBACK",
    "ADV17_MERKLE_ROOT_TAMPER",
]


def _ed_decode(b: bytes) -> Tuple[int, int]:
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    u = (y * y - 1) % P_ED25519
    v = (D_ED25519 * y * y + 1) % P_ED25519
    x2 = (u * pow(v, P_ED25519 - 2, P_ED25519)) % P_ED25519
    x = pow(x2, (P_ED25519 + 3) // 8, P_ED25519)
    if (x * x) % P_ED25519 != x2:
        x = (x * SQRT_M1) % P_ED25519
    if (x & 1) != sign:
        x = (P_ED25519 - x) % P_ED25519
    return x, y


def _ed_encode(pt: Tuple[int, int]) -> bytes:
    x, y = pt
    ba = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        ba[31] |= 0x80
    return bytes(ba)


def _ed_add(P: Tuple[int, int], Q: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = P
    x2, y2 = Q
    dx = (D_ED25519 * x1 * x2 * y1 * y2) % P_ED25519
    x3 = ((x1 * y2 + y1 * x2) * pow((1 + dx) % P_ED25519, P_ED25519 - 2, P_ED25519)) % P_ED25519
    y3 = ((y1 * y2 + x1 * x2) * pow((1 - dx) % P_ED25519, P_ED25519 - 2, P_ED25519)) % P_ED25519
    return x3, y3


T2_PT = (0, P_ED25519 - 1)  # exact order-2 torsion point (ecff..7f)
T4_PT = _ed_decode(SMALL_ORDER_0080)  # exact order-4 torsion point (00..0080)
B_PT = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)


def _ed_mul(P: Tuple[int, int], k: int) -> Tuple[int, int]:
    R = (0, 1)
    A = P
    while k > 0:
        if k & 1:
            R = _ed_add(R, A)
        A = _ed_add(A, A)
        k >>= 1
    return R


def generate_zip215_resigned_block(*, seed: int, num_records: int, variant: str) -> Tuple[bytes, Dict[str, Any]]:
    """Build a genuinely re-signed ZIP-215 block where torsioned-R (R' = rB + T2) or
    mixed-order-A (A' = aB + T4) records satisfy 8*(S*B - R' - h*A') == O cleanly."""
    rng = random.Random(seed)
    # Build prime-order scalar a and pubkey A' = a*B (+ T4 for mixed_order_a)
    a = int.from_bytes(rng.randbytes(32), "little") % (L_ED25519 - 1) + 1
    A_prime = _ed_mul(B_PT, a)
    A_pt = _ed_add(A_prime, T4_PT) if variant == "ZIP215_RESIGNED_MIXED_ORDER_A" else A_prime
    A_bytes = _ed_encode(A_pt)

    records = []
    prev_hash = b"\x00" * 32
    cur_ts = 1766188800
    for i in range(num_records):
        payload = rng.randbytes(rng.randint(128, 256))
        rec_hash = hashlib.sha256(payload).digest()
        cur_ts += 1
        hdr80 = struct.pack("<Qq", i, cur_ts) + prev_hash + rec_hash
        r = int.from_bytes(rng.randbytes(32), "little") % (L_ED25519 - 1) + 1
        R_pt = _ed_mul(B_PT, r)
        if variant == "ZIP215_RESIGNED_TORSIONED_R" and i in (3, 19, num_records - 1):
            R_pt = _ed_add(R_pt, T2_PT)
        R_bytes = _ed_encode(R_pt)
        h = int.from_bytes(hashlib.sha512(R_bytes + A_bytes + hdr80).digest(), "little") % L_ED25519
        S = (r + h * a) % L_ED25519
        sig_bytes = R_bytes + S.to_bytes(32, "little")
        records.append((i, cur_ts, prev_hash, rec_hash, A_bytes, sig_bytes, payload))
        prev_hash = rec_hash

    leaves = [hashlib.sha256(b"\x00" + r[3] + r[4] + r[5]).digest() for r in records]
    root = rfc6962_root(leaves)
    parts = [b"TBLK1\x00\x00\x00", struct.pack("<II", num_records, 5), root]
    for i, ts, ph, rh, pub, sig, pl in records:
        parts.extend([struct.pack("<Qq", i, ts), ph, rh, pub, sig, struct.pack("<I", len(pl)), pl])
    return b"".join(parts), {"variant": variant, "num_records": num_records, "expected_merkle_root_hex": root.hex()}


def _largest_pow2_lt(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def rfc6962_root(leaves: List[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _largest_pow2_lt(n)
    return hashlib.sha256(b"\x01" + rfc6962_root(leaves[:k]) + rfc6962_root(leaves[k:])).digest()


def _deterministic_ed25519_key(rng: random.Random) -> Tuple[Ed25519PrivateKey, bytes]:
    seed = rng.randbytes(32)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub


def generate_tblk1(
    *,
    seed: int,
    num_records: int,
    num_keys: int,
    min_payload: int = 128,
    max_payload: int = 512,
    max_skew_sec: int = 5,
    fault: Optional[str] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    rng = random.Random(seed)
    keys = [_deterministic_ed25519_key(rng) for _ in range(num_keys)]

    records: List[Dict[str, Any]] = []
    prev_hash = b"\x00" * 32
    cur_ts = 1766188800

    for i in range(num_records):
        plen = rng.randint(min_payload, max_payload)
        payload = rng.randbytes(plen)
        rec_hash = hashlib.sha256(payload).digest()
        cur_ts += rng.randint(0, 3)
        priv, pub = keys[i % num_keys]
        hdr80 = struct.pack("<Qq", i, cur_ts) + prev_hash + rec_hash
        sig = priv.sign(hdr80)
        records.append({
            "seq": i,
            "ts": cur_ts,
            "prev_hash": bytearray(prev_hash),
            "rec_hash": bytearray(rec_hash),
            "pub": bytearray(pub),
            "sig": bytearray(sig),
            "payload": bytearray(payload),
        })
        prev_hash = rec_hash

    expected_fail_index = -1
    expected_error = "OK"
    corrupt_root = False

    if fault is not None:
        idx = rng.randint(max(1, num_records // 5), max(2, (num_records * 4) // 5))
        if fault == "ADV01_SIG_S_BITFLIP":
            records[idx]["sig"][40] ^= 0x04
            expected_fail_index, expected_error = idx, "ED25519_SIG_INVALID"
        elif fault == "ADV02_DUAL_SIG_LOWEST_INDEX":
            idx2 = min(num_records - 1, idx + rng.randint(5, 30))
            records[idx]["sig"][10] ^= 0x80
            records[idx2]["sig"][50] ^= 0x01
            expected_fail_index, expected_error = idx, "ED25519_SIG_INVALID"
        elif fault == "ADV03_NONCANONICAL_S_GE_L":
            s_val = int.from_bytes(records[idx]["sig"][32:64], "little")
            malleated = s_val + L_ED25519
            if malleated >= (1 << 256):
                malleated = L_ED25519
            records[idx]["sig"][32:64] = malleated.to_bytes(32, "little")
            expected_fail_index, expected_error = idx, "ED25519_SIG_INVALID"
        elif fault == "ADV04_SMALL_ORDER_ECFF7F":
            records[idx]["pub"][:] = SMALL_ORDER_ECFF7F
            expected_fail_index, expected_error = idx, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
        elif fault == "ADV05_SMALL_ORDER_0080":
            records[idx]["pub"][:] = SMALL_ORDER_0080
            expected_fail_index, expected_error = idx, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
        elif fault == "ADV06_NONCANONICAL_PUBKEY_Y_GE_P":
            records[idx]["pub"][:] = NONCANON_Y_GE_P
            expected_fail_index, expected_error = idx, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
        elif fault == "ADV07_NONCANONICAL_PUBKEY_NEG0":
            records[idx]["pub"][:] = NONCANON_NEG0
            expected_fail_index, expected_error = idx, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
        elif fault == "ADV08_NONCANONICAL_ECFFFF_NEG0":
            records[idx]["pub"][:] = NONCANON_ECFFFF_NEG0
            expected_fail_index, expected_error = idx, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
        elif fault == "ADV09_OFF_CURVE_PUBKEY":
            records[idx]["pub"][:] = OFF_CURVE_PUB
            expected_fail_index, expected_error = idx, "ED25519_SIG_INVALID"
        elif fault == "ADV10_BOUNDARY_INDEX_0_SIG":
            records[0]["sig"][35] ^= 0x01
            expected_fail_index, expected_error = 0, "ED25519_SIG_INVALID"
        elif fault == "ADV11_BOUNDARY_LAST_INDEX_SIG":
            records[num_records - 1]["sig"][35] ^= 0x02
            expected_fail_index, expected_error = num_records - 1, "ED25519_SIG_INVALID"
        elif fault == "ADV12_TORSIONED_R_FORGED_PAIR":
            idx2 = min(num_records - 1, idx + 1)
            for j in (idx, idx2):
                R_pt = _ed_decode(bytes(records[j]["sig"][:32]))
                records[j]["sig"][:32] = _ed_encode(_ed_add(R_pt, T2_PT))
            expected_fail_index, expected_error = idx, "ED25519_SIG_INVALID"
        elif fault == "ADV13_MIXED_ORDER_A_FORGED":
            A_pt = _ed_decode(bytes(records[idx]["pub"]))
            records[idx]["pub"][:] = _ed_encode(_ed_add(A_pt, T4_PT))
            expected_fail_index, expected_error = idx, "ED25519_SIG_INVALID"
        elif fault == "ADV14_PAYLOAD_TAMPER":
            records[idx]["payload"][0] ^= 0x01
            expected_fail_index, expected_error = idx, "PAYLOAD_HASH_MISMATCH"
        elif fault == "ADV15_CHAIN_FORK":
            records[idx]["prev_hash"][0] ^= 0xFF
            expected_fail_index, expected_error = idx, "CHAIN_FORK_MISMATCH"
        elif fault == "ADV16_TIMESTAMP_ROLLBACK":
            records[idx]["ts"] = records[idx - 1]["ts"] - (max_skew_sec + 30)
            expected_fail_index, expected_error = idx, "TIMESTAMP_ROLLBACK"
        elif fault == "ADV17_MERKLE_ROOT_TAMPER":
            corrupt_root = True
            expected_fail_index, expected_error = -1, "MERKLE_ROOT_MISMATCH"
        else:
            raise ValueError(f"Unknown fault: {fault}")

    leaves = [
        hashlib.sha256(b"\x00" + bytes(r["rec_hash"]) + bytes(r["pub"]) + bytes(r["sig"])).digest()
        for r in records
    ]
    root = bytearray(rfc6962_root(leaves))
    if corrupt_root:
        root[0] ^= 0x55

    parts = [b"TBLK1\x00\x00\x00", struct.pack("<II", num_records, max_skew_sec), bytes(root)]
    for r in records:
        parts.append(struct.pack("<Qq", r["seq"], r["ts"]))
        parts.append(bytes(r["prev_hash"]))
        parts.append(bytes(r["rec_hash"]))
        parts.append(bytes(r["pub"]))
        parts.append(bytes(r["sig"]))
        parts.append(struct.pack("<I", len(r["payload"])))
        parts.append(bytes(r["payload"]))

    blob = b"".join(parts)
    meta = {
        "seed": seed,
        "num_records": num_records,
        "num_keys": num_keys,
        "fault": fault,
        "expected_valid": fault is None,
        "expected_fail_index": expected_fail_index,
        "expected_error": expected_error,
        "expected_merkle_root_hex": rfc6962_root(leaves).hex(),
        "bytes": len(blob),
    }
    return blob, meta


def compile_binaries() -> Dict[str, Path]:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    ossl_prefix = subprocess.check_output(["brew", "--prefix", "openssl@4"], text=True).strip()
    cand_bin = BIN_DIR / "testied_fast_verifier"
    ossl_bin = BIN_DIR / "baseline_openssl"
    go_bin = BIN_DIR / "baseline_go"
    go_batch_bin = BIN_DIR / "baseline_go_batch"

    subprocess.run(
        [
            "clang", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror",
            f"-I{ossl_prefix}/include", f"-L{ossl_prefix}/lib",
            f"-Wl,-rpath,{ossl_prefix}/lib",
            str(SOTA_DIR / "testied_fast_verifier.c"), "-lcrypto", "-o", str(cand_bin),
        ],
        check=True,
    )
    subprocess.run(
        [
            "clang", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror",
            f"-I{ossl_prefix}/include", f"-L{ossl_prefix}/lib",
            f"-Wl,-rpath,{ossl_prefix}/lib",
            str(SOTA_DIR / "baseline_openssl.c"), "-lcrypto", "-o", str(ossl_bin),
        ],
        check=True,
    )
    subprocess.run(["go", "build", "-o", str(go_bin), "."], cwd=str(SOTA_DIR / "baseline_go"), check=True)
    subprocess.run(["go", "mod", "tidy"], cwd=str(SOTA_DIR / "baseline_go_batch"), check=True)
    subprocess.run(["go", "build", "-o", str(go_batch_bin), "."], cwd=str(SOTA_DIR / "baseline_go_batch"), check=True)
    return {"candidate": cand_bin, "go_batch": go_batch_bin, "go": go_bin, "openssl": ossl_bin}


def _child_cpu_ms() -> float:
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (ru.ru_utime + ru.ru_stime) * 1000.0


def run_engine(binary: Path, tblk_path: Path, iters: int, *, go_single_thread: bool = False) -> Dict[str, Any]:
    env = os.environ.copy()
    if go_single_thread:
        env["GOMAXPROCS"] = "1"
    c0 = _child_cpu_ms()
    proc = subprocess.run(
        [str(binary), str(tblk_path), str(iters)],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=True,
    )
    c1 = _child_cpu_ms()
    out = json.loads(proc.stdout.strip())
    out["rusage_children_cpu_ms_per_iter"] = round((c1 - c0) / max(iters, 1), 4)
    return out


def _derive_block_seed(base_seed: int, label: str) -> int:
    """Collision-free SHA-256 seed derivation (zero consecutive base_seed overlap)."""
    return int.from_bytes(hashlib.sha256(f"testied-sota-v3:{base_seed}:{label}".encode("utf-8")).digest()[:8], "little")


def default_workload_spec(base_seed: int) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    clean_specs = [
        {"block_id": "BLK0_WARD_K1", "seed": _derive_block_seed(base_seed, "BLK0_WARD_K1"), "num_records": 1024, "num_keys": 1, "min_payload": 128, "max_payload": 512},
        {"block_id": "BLK1_HOSP_K16", "seed": _derive_block_seed(base_seed, "BLK1_HOSP_K16"), "num_records": 1536, "num_keys": 16, "min_payload": 128, "max_payload": 768},
        {"block_id": "BLK2_CONSORT_K64", "seed": _derive_block_seed(base_seed, "BLK2_CONSORT_K64"), "num_records": 2048, "num_keys": 64, "min_payload": 256, "max_payload": 1024},
        {"block_id": "BLK3_SHIFT_ALL_DISTINCT_KN", "seed": _derive_block_seed(base_seed, "BLK3_SHIFT_ALL_DISTINCT_KN"), "num_records": 1024, "num_keys": 1024, "min_payload": 128, "max_payload": 512},
        {"block_id": "BLK4_NONPOW2_K32", "seed": _derive_block_seed(base_seed, "BLK4_NONPOW2_K32"), "num_records": 1777, "num_keys": 32, "min_payload": 96, "max_payload": 1024},
    ]
    adv_specs = [
        {"block_id": flt, "seed": _derive_block_seed(base_seed, flt), "num_records": 256, "num_keys": 16, "fault": flt}
        for flt in ALL_FAULTS
    ]
    return clean_specs, adv_specs


def evaluate_suite(
    bins: Dict[str, Path],
    base_seed: int,
    *,
    clean_specs: Optional[List[Dict[str, Any]]] = None,
    adv_specs: Optional[List[Dict[str, Any]]] = None,
    iters: int = 3,
    determinism_repeats: int = 3,
    adv_repeats: int = 3,
) -> Dict[str, Any]:
    default_clean, default_adv = default_workload_spec(base_seed)
    if clean_specs is None:
        clean_specs = default_clean
    if adv_specs is None:
        adv_specs = default_adv

    clean_rows: List[Dict[str, Any]] = []
    adv_rows: List[Dict[str, Any]] = []
    parity_errors: List[str] = []

    orders = [
        ("candidate", "go_batch", "go", "openssl"),
        ("go_batch", "go", "openssl", "candidate"),
        ("go", "openssl", "candidate", "go_batch"),
        ("openssl", "candidate", "go_batch", "go"),
    ]

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)

        for b_idx, spec in enumerate(clean_specs):
            blob, meta = generate_tblk1(
                seed=spec["seed"],
                num_records=spec["num_records"],
                num_keys=spec["num_keys"],
                min_payload=spec.get("min_payload", 128),
                max_payload=spec.get("max_payload", 512),
            )
            fpath = tdir / f"{spec['block_id']}.tblk"
            fpath.write_bytes(blob)

            per_eng_cpu: Dict[str, List[float]] = {e: [] for e in ENGINES}
            per_eng_os_cpu: Dict[str, List[float]] = {e: [] for e in ENGINES}
            last_res: Dict[str, Dict[str, Any]] = {}

            for rep in range(determinism_repeats):
                for eng in orders[(b_idx + rep) % len(orders)]:
                    r = run_engine(bins[eng], fpath, iters, go_single_thread=(eng in ("go", "go_batch")))
                    last_res[eng] = r
                    per_eng_cpu[eng].append(float(r["cpu_ms"]))
                    per_eng_os_cpu[eng].append(float(r["rusage_children_cpu_ms_per_iter"]))
                    if not r["valid"] or r["error_code"] != "OK" or r["fail_index"] != -1:
                        parity_errors.append(f"{spec['block_id']}:{eng}:rep{rep}:unexpected_invalid:{r}")
                    if r["merkle_root_hex"] != meta["expected_merkle_root_hex"]:
                        parity_errors.append(f"{spec['block_id']}:{eng}:rep{rep}:root_mismatch")

            med = {e: statistics.median(per_eng_cpu[e]) for e in ENGINES}
            os_med = {e: statistics.median(per_eng_os_cpu[e]) for e in ENGINES}
            clean_rows.append({
                "block_id": spec["block_id"],
                "num_records": spec["num_records"],
                "num_keys": spec["num_keys"],
                "bytes": meta["bytes"],
                "merkle_root_hex": meta["expected_merkle_root_hex"],
                "candidate_cpu_ms": round(med["candidate"], 4),
                "go_batch_cpu_ms": round(med["go_batch"], 4),
                "go_cpu_ms": round(med["go"], 4),
                "openssl_cpu_ms": round(med["openssl"], 4),
                "os_rusage_cpu_ms": {e: round(os_med[e], 4) for e in ENGINES},
                "speedup_vs_go_batch": round(med["go_batch"] / max(med["candidate"], 1e-6), 4),
                "speedup_vs_go": round(med["go"] / max(med["candidate"], 1e-6), 4),
                "speedup_vs_openssl": round(med["openssl"] / max(med["candidate"], 1e-6), 4),
                "parity_ok": len({last_res[e]["merkle_root_hex"] for e in ENGINES} | {meta["expected_merkle_root_hex"]}) == 1,
            })

        # Adversarial blocks executed adv_repeats times each to prove CSPRNG determinism (B6)
        for spec in adv_specs:
            blob, meta = generate_tblk1(
                seed=spec["seed"],
                num_records=spec["num_records"],
                num_keys=spec["num_keys"],
                fault=spec["fault"],
            )
            fpath = tdir / f"{spec['block_id']}.tblk"
            fpath.write_bytes(blob)

            eng_last: Dict[str, Dict[str, Any]] = {}
            all_reps_ok = True
            for rep in range(adv_repeats):
                for eng in ENGINES:
                    r = run_engine(bins[eng], fpath, 1, go_single_thread=(eng in ("go", "go_batch")))
                    eng_last[eng] = r
                    if r["valid"] is not False:
                        all_reps_ok = False
                        parity_errors.append(f"{spec['block_id']}:{eng}:rep{rep}:FALSE_ACCEPT")
                    if r["fail_index"] != meta["expected_fail_index"]:
                        all_reps_ok = False
                        parity_errors.append(
                            f"{spec['block_id']}:{eng}:rep{rep}:fail_index:got={r['fail_index']},exp={meta['expected_fail_index']}"
                        )
                    if r["error_code"] != meta["expected_error"]:
                        all_reps_ok = False
                        parity_errors.append(
                            f"{spec['block_id']}:{eng}:rep{rep}:error_code:got={r['error_code']},exp={meta['expected_error']}"
                        )

            adv_rows.append({
                "block_id": spec["block_id"],
                "fault": spec["fault"],
                "repeats": adv_repeats,
                "expected_fail_index": meta["expected_fail_index"],
                "expected_error": meta["expected_error"],
                "candidate_cpu_ms": round(eng_last["candidate"]["cpu_ms"], 4),
                "go_batch_cpu_ms": round(eng_last["go_batch"]["cpu_ms"], 4),
                "exact_parity_all_repeats": all_reps_ok,
            })

        # Normative ZIP-215 re-signed torsion conformance check (candidate vs upstream ed25519consensus)
        zip215_rows: List[Dict[str, Any]] = []
        for variant in ("ZIP215_RESIGNED_TORSIONED_R", "ZIP215_RESIGNED_MIXED_ORDER_A"):
            zblob, zmeta = generate_zip215_resigned_block(seed=_derive_block_seed(base_seed, variant), num_records=32, variant=variant)
            zfpath = tdir / f"{variant}.tblk"
            zfpath.write_bytes(zblob)
            z_ok = True
            for rep in range(adv_repeats):
                for eng in ("candidate", "go_batch"):
                    zr = run_engine(bins[eng], zfpath, 1, go_single_thread=(eng == "go_batch"))
                    if not zr["valid"] or zr["merkle_root_hex"] != zmeta["expected_merkle_root_hex"]:
                        z_ok = False
                        parity_errors.append(f"{variant}:{eng}:rep{rep}:zip215_conformance_failed:{zr}")
            zip215_rows.append({"variant": variant, "repeats": adv_repeats, "candidate_and_ed25519consensus_agree_valid": z_ok})

    tot_c = sum(r["candidate_cpu_ms"] for r in clean_rows)
    tot_gb = sum(r["go_batch_cpu_ms"] for r in clean_rows)
    tot_g = sum(r["go_cpu_ms"] for r in clean_rows)
    tot_o = sum(r["openssl_cpu_ms"] for r in clean_rows)
    agg_vs_gb = round(tot_gb / max(tot_c, 1e-6), 4)
    agg_vs_g = round(tot_g / max(tot_c, 1e-6), 4)
    agg_vs_o = round(tot_o / max(tot_c, 1e-6), 4)

    os_tot_c = sum(r["os_rusage_cpu_ms"]["candidate"] for r in clean_rows)
    os_tot_gb = sum(r["os_rusage_cpu_ms"]["go_batch"] for r in clean_rows)
    os_tot_g = sum(r["os_rusage_cpu_ms"]["go"] for r in clean_rows)
    os_tot_o = sum(r["os_rusage_cpu_ms"]["openssl"] for r in clean_rows)
    os_sp_gb = round(os_tot_gb / max(os_tot_c, 1e-6), 4)
    os_sp_g = round(os_tot_g / max(os_tot_c, 1e-6), 4)
    os_sp_o = round(os_tot_o / max(os_tot_c, 1e-6), 4)

    shift_rows = [r for r in clean_rows if r["num_keys"] == r["num_records"]]
    shift_ok = bool(shift_rows) and all(
        r["speedup_vs_go_batch"] > 1.0 and r["speedup_vs_go"] >= 1.5 and r["speedup_vs_openssl"] >= 1.5
        for r in shift_rows
    )

    gates = {
        "G1_clean_4engine_bit_exact_parity": all(r["parity_ok"] for r in clean_rows) and len(clean_rows) >= 5,
        "G2_adversarial_17faults_3x_zero_false_accept": all(r["exact_parity_all_repeats"] for r in adv_rows) and len(adv_rows) >= 17 and all(z["candidate_and_ed25519consensus_agree_valid"] for z in zip215_rows),
        "G3_beat_go_single_all_blocks_and_agg_ge_2x": all(r["speedup_vs_go"] > 1.0 for r in clean_rows) and agg_vs_g >= 2.0,
        "G4_beat_openssl_hashmap_all_blocks_and_agg_ge_2x": all(r["speedup_vs_openssl"] > 1.0 for r in clean_rows) and agg_vs_o >= 2.0,
        "G5_beat_upstream_ed25519consensus_batch_all_blocks": all(r["speedup_vs_go_batch"] > 1.0 for r in clean_rows) and agg_vs_gb >= 1.25,
        "G6_worst_case_all_distinct_keys_shift": shift_ok,
        "G7_determinism_clean_and_adv_zero_errors": len(parity_errors) == 0,
        "G8_os_rusage_crosscheck_speedup": os_sp_gb >= 1.25 and os_sp_g >= 2.0 and os_sp_o >= 2.0,
    }
    return {
        "schema": "testied-sota-eval-result/v3",
        "protocol_standard": "Normative IETF RFC 6962 + IETF RFC 8032 §5.1.7 / ZIP-215 Cofactored Ed25519 (candidate & upstream ed25519consensus v0.2.0); cofactorless legacy Go/OpenSSL baselines compared strictly on prime-order & 17 rejection faults",
        "base_seed": base_seed,
        "total_clean_records": sum(r["num_records"] for r in clean_rows),
        "total_adversarial_records": sum(s["num_records"] for s in adv_specs),
        "total_candidate_cpu_ms": round(tot_c, 4),
        "total_go_batch_cpu_ms": round(tot_gb, 4),
        "total_go_cpu_ms": round(tot_g, 4),
        "total_openssl_cpu_ms": round(tot_o, 4),
        "aggregate_speedup_vs_go_batch": agg_vs_gb,
        "aggregate_speedup_vs_go": agg_vs_g,
        "aggregate_speedup_vs_openssl": agg_vs_o,
        "os_rusage_crosscheck_speedup": {
            "vs_go_batch": os_sp_gb,
            "vs_go": os_sp_g,
            "vs_openssl": os_sp_o,
        },
        "min_block_speedup_vs_go_batch": min(r["speedup_vs_go_batch"] for r in clean_rows),
        "min_block_speedup_vs_go": min(r["speedup_vs_go"] for r in clean_rows),
        "min_block_speedup_vs_openssl": min(r["speedup_vs_openssl"] for r in clean_rows),
        "gates": gates,
        "all_gates_pass": all(gates.values()),
        "parity_errors": parity_errors,
        "zip215_resigned_conformance": zip215_rows,
        "clean_blocks": clean_rows,
        "adversarial_blocks": adv_rows,
    }


def run_multiseed_readiness(
    bins: Dict[str, Path],
    *,
    dev_seeds: List[int],
    iters: int = 2,
    repeats: int = 2,
    adv_repeats: int = 2,
    n_boot: int = 300,
) -> Dict[str, Any]:
    """Directive 22 §2-1 genuine whole-seed cluster bootstrap readiness test:
    Executes fresh independent workloads across distinct seeds (re-running all correctness,
    adversarial, and ZIP-215 conformance gates on every seed), then performs >=200 whole-seed
    cluster bootstrap resamples to estimate simultaneous pass rate and 95% CIs."""
    seed_reports: List[Dict[str, Any]] = []
    for s in dev_seeds:
        rep = evaluate_suite(bins, s, iters=iters, determinism_repeats=repeats, adv_repeats=adv_repeats)
        seed_reports.append(rep)

    rng = random.Random(dev_seeds[0] + 77777)
    sim_passes = 0
    r_gb, r_g, r_o = [], [], []
    k_seeds = len(seed_reports)
    for _ in range(n_boot):
        # True whole-seed cluster bootstrap: resample k_seeds complete seeds with replacement
        draw = [rng.choice(seed_reports) for _ in range(k_seeds)]
        tc = sum(r["total_candidate_cpu_ms"] for r in draw)
        tgb = sum(r["total_go_batch_cpu_ms"] for r in draw)
        tg = sum(r["total_go_cpu_ms"] for r in draw)
        to = sum(r["total_openssl_cpu_ms"] for r in draw)
        agb = tgb / max(tc, 1e-6)
        ag = tg / max(tc, 1e-6)
        ao = to / max(tc, 1e-6)
        r_gb.append(agb); r_g.append(ag); r_o.append(ao)
        if all(r["all_gates_pass"] for r in draw) and agb >= 1.25 and ag >= 2.0 and ao >= 2.0:
            sim_passes += 1

    r_gb.sort(); r_g.sort(); r_o.sort()
    lo, hi = int(0.025 * n_boot), min(n_boot - 1, int(0.975 * n_boot))
    pass_rate = sim_passes / n_boot

    return {
        "schema": "testied-sota-readiness-v3",
        "independent_dev_seeds": dev_seeds,
        "seeds_all_gates_pass": sum(1 for r in seed_reports if r["all_gates_pass"]),
        "total_seeds": len(seed_reports),
        "n_boot": n_boot,
        "bootstrap_method": "whole_seed_cluster_bootstrap",
        "simultaneous_pass_rate": round(pass_rate, 4),
        "directive_22_threshold": 0.80,
        "readiness_pass": pass_rate >= 0.80 and all(r["all_gates_pass"] for r in seed_reports),
        "upstream_ed25519consensus_speedup_ci95": [round(r_gb[lo], 4), round(r_gb[hi], 4)],
        "go_single_speedup_ci95": [round(r_g[lo], 4), round(r_g[hi], 4)],
        "openssl_hashmap_speedup_ci95": [round(r_o[lo], 4), round(r_o[hi], 4)],
        "per_seed_summaries": [
            {
                "seed": r["base_seed"],
                "all_gates_pass": r["all_gates_pass"],
                "agg_vs_ed25519consensus": r["aggregate_speedup_vs_go_batch"],
                "agg_vs_go": r["aggregate_speedup_vs_go"],
                "agg_vs_openssl": r["aggregate_speedup_vs_openssl"],
                "os_rusage_crosscheck": r["os_rusage_crosscheck_speedup"],
                "min_vs_ed25519consensus": r["min_block_speedup_vs_go_batch"],
                "parity_errors": len(r["parity_errors"]),
            }
            for r in seed_reports
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("dev", "readiness", "holdout"), default="dev")
    ap.add_argument("--seed", type=int, default=20261220)
    ap.add_argument("--dev-seeds", type=str, default="20261210,20261211,20261212,20261213,20261214,20261215")
    ap.add_argument("--iters", type=int, default=2)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--adv-repeats", type=int, default=3)
    ap.add_argument("--config-json", type=str, default=None)
    ap.add_argument("--out", type=str, default=None)
    args = ap.parse_args()

    bins = compile_binaries()

    if args.mode == "readiness":
        seeds = [int(x.strip()) for x in args.dev_seeds.split(",") if x.strip()]
        report = run_multiseed_readiness(
            bins, dev_seeds=seeds, iters=args.iters, repeats=args.repeats, adv_repeats=args.adv_repeats, n_boot=300
        )
        ok = report["readiness_pass"]
    else:
        clean_specs = adv_specs = None
        if args.config_json:
            cfg = json.loads(Path(args.config_json).read_text(encoding="utf-8"))
            clean_specs = cfg.get("clean_specs")
            adv_specs = cfg.get("adv_specs")
            if "base_seed" in cfg:
                args.seed = int(cfg["base_seed"])
        report = evaluate_suite(
            bins,
            args.seed,
            clean_specs=clean_specs,
            adv_specs=adv_specs,
            iters=args.iters,
            determinism_repeats=args.repeats,
            adv_repeats=args.adv_repeats,
        )
        report["mode"] = args.mode
        ok = report["all_gates_pass"]

    out_str = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(out_str + "\n", encoding="utf-8")
    print(out_str)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
