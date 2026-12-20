/*
 * Testied Fast Clinical Evidence Verifier (C11 + OpenSSL 4 ASM SHA2 + Radix-2^51
 * Edwards25519 + 128-bit CSPRNG Pippenger Batch Verification + O(log N) Streaming
 * RFC 6962 Merkle Tree + Fail-Closed Tamper Bisection).
 *
 * Strictly enforces:
 *   1. Exact SHA-256 over every raw clinical record payload (`SHA256(payload) == record_hash`)
 *   2. Monotonic sequence (`seq == i`), unbroken chain (`prev_hash == prior record_hash`),
 *      and bounded UTC timestamp monotonicity (`ts >= prev_ts - max_skew_sec`)
 *   3. Exact RFC 6962 Merkle Tree root (`0x00 || rec_hash || pub || sig`, `0x01 || L || R`)
 *   4. Normative IETF RFC 8032 §5.1.7 / Zcash ZIP-215 cofactored Ed25519 verification:
 *      - Canonical encoding `y < 2^255 - 19`, no `-0` sign bit on `x == 0`
 *      - Strict mathematical small-order torsion rejection (`8 * A != O`)
 *      - Strict canonical scalar `S < L`
 *      - Cofactored 128-bit CSPRNG randomized batch check `8*(S_sum*B - sum(z_i*R_i) - sum(c_k*A_k)) == O`,
 *        with automatic fail-closed binary-search bisection + linear single-verify fallback
 *        to pinpoint the exact lowest failing record index on any tampered signature.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

/* --------------------------------------------------------------------------
 * Field Arithmetic: GF(2^255 - 19) in Radix-2^51 (5 x uint64_t limbs)
 * -------------------------------------------------------------------------- */
typedef uint64_t fe[5];
static const uint64_t M51 = (1ULL << 51) - 1ULL;

static const fe FE_D = {
    0x34dca135978a3ULL, 0x1a8283b156ebdULL, 0x5e7a26001c029ULL,
    0x739c663a03cbbULL, 0x52036cee2b6ffULL
};
static const fe FE_D2 = {
    0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL,
    0x6738cc7407977ULL, 0x2406d9dc56dffULL
};
static const fe FE_SQRTM1 = {
    0x61b274a0ea0b0ULL, 0x0d5a5fc8f189dULL, 0x7ef5e9cbd0c60ULL,
    0x78595a6804c9eULL, 0x2b8324804fc1dULL
};
static const fe FE_BX = {
    0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL,
    0x1ff60527118feULL, 0x216936d3cd6e5ULL
};
static const fe FE_BY = {
    0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL,
    0x3333333333333ULL, 0x6666666666666ULL
};
static const fe FE_BT = {
    0x68ab3a5b7dda3ULL, 0x00eea2a5eadbbULL, 0x2af8df483c27eULL,
    0x332b375274732ULL, 0x67875f0fd78b7ULL
};

static inline void fe_0(fe h) { h[0] = h[1] = h[2] = h[3] = h[4] = 0; }
static inline void fe_1(fe h) { h[0] = 1; h[1] = h[2] = h[3] = h[4] = 0; }
static inline void fe_copy(fe h, const fe f) {
    h[0] = f[0]; h[1] = f[1]; h[2] = f[2]; h[3] = f[3]; h[4] = f[4];
}

static inline void fe_reduce(fe h) {
    uint64_t c;
    c = h[0] >> 51; h[0] &= M51; h[1] += c;
    c = h[1] >> 51; h[1] &= M51; h[2] += c;
    c = h[2] >> 51; h[2] &= M51; h[3] += c;
    c = h[3] >> 51; h[3] &= M51; h[4] += c;
    c = h[4] >> 51; h[4] &= M51; h[0] += c * 19ULL;
    c = h[0] >> 51; h[0] &= M51; h[1] += c;
}

static inline void fe_add(fe h, const fe f, const fe g) {
    h[0] = f[0] + g[0];
    h[1] = f[1] + g[1];
    h[2] = f[2] + g[2];
    h[3] = f[3] + g[3];
    h[4] = f[4] + g[4];
}

/* Add 4*p before subtracting so inputs up to 4*2^51 never underflow. */
static inline void fe_sub(fe h, const fe f, const fe g) {
    h[0] = (f[0] + 0x1fffffffffffb4ULL) - g[0];
    h[1] = (f[1] + 0x1ffffffffffffcULL) - g[1];
    h[2] = (f[2] + 0x1ffffffffffffcULL) - g[2];
    h[3] = (f[3] + 0x1ffffffffffffcULL) - g[3];
    h[4] = (f[4] + 0x1ffffffffffffcULL) - g[4];
    fe_reduce(h);
}

static inline void fe_neg(fe h, const fe f) {
    fe z;
    fe_0(z);
    fe_sub(h, z, f);
}

static inline void fe_mul(fe h, const fe f, const fe g) {
    uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    uint64_t g1_19 = g1 * 19ULL;
    uint64_t g2_19 = g2 * 19ULL;
    uint64_t g3_19 = g3 * 19ULL;
    uint64_t g4_19 = g4 * 19ULL;

    unsigned __int128 t0 = (unsigned __int128)f0 * g0 + (unsigned __int128)f1 * g4_19
                         + (unsigned __int128)f2 * g3_19 + (unsigned __int128)f3 * g2_19
                         + (unsigned __int128)f4 * g1_19;
    unsigned __int128 t1 = (unsigned __int128)f0 * g1 + (unsigned __int128)f1 * g0
                         + (unsigned __int128)f2 * g4_19 + (unsigned __int128)f3 * g3_19
                         + (unsigned __int128)f4 * g2_19;
    unsigned __int128 t2 = (unsigned __int128)f0 * g2 + (unsigned __int128)f1 * g1
                         + (unsigned __int128)f2 * g0 + (unsigned __int128)f3 * g4_19
                         + (unsigned __int128)f4 * g3_19;
    unsigned __int128 t3 = (unsigned __int128)f0 * g3 + (unsigned __int128)f1 * g2
                         + (unsigned __int128)f2 * g1 + (unsigned __int128)f3 * g0
                         + (unsigned __int128)f4 * g4_19;
    unsigned __int128 t4 = (unsigned __int128)f0 * g4 + (unsigned __int128)f1 * g3
                         + (unsigned __int128)f2 * g2 + (unsigned __int128)f3 * g1
                         + (unsigned __int128)f4 * g0;

    uint64_t r0 = (uint64_t)t0 & M51; t1 += (uint64_t)(t0 >> 51);
    uint64_t r1 = (uint64_t)t1 & M51; t2 += (uint64_t)(t1 >> 51);
    uint64_t r2 = (uint64_t)t2 & M51; t3 += (uint64_t)(t2 >> 51);
    uint64_t r3 = (uint64_t)t3 & M51; t4 += (uint64_t)(t3 >> 51);
    uint64_t r4 = (uint64_t)t4 & M51;
    uint64_t c  = (uint64_t)(t4 >> 51);

    r0 += c * 19ULL;
    c = r0 >> 51; r0 &= M51;
    r1 += c;

    h[0] = r0; h[1] = r1; h[2] = r2; h[3] = r3; h[4] = r4;
}

static inline void fe_sq(fe h, const fe f) {
    uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    uint64_t f0_2 = f0 * 2ULL;
    uint64_t f1_2 = f1 * 2ULL;
    uint64_t f1_38 = f1 * 38ULL;
    uint64_t f2_38 = f2 * 38ULL;
    uint64_t f3_19 = f3 * 19ULL;
    uint64_t f3_38 = f3 * 38ULL;
    uint64_t f4_19 = f4 * 19ULL;

    unsigned __int128 t0 = (unsigned __int128)f0 * f0 + (unsigned __int128)f1_38 * f4 + (unsigned __int128)f2_38 * f3;
    unsigned __int128 t1 = (unsigned __int128)f0_2 * f1 + (unsigned __int128)f2_38 * f4 + (unsigned __int128)f3_19 * f3;
    unsigned __int128 t2 = (unsigned __int128)f0_2 * f2 + (unsigned __int128)f1 * f1 + (unsigned __int128)f3_38 * f4;
    unsigned __int128 t3 = (unsigned __int128)f0_2 * f3 + (unsigned __int128)f1_2 * f2 + (unsigned __int128)f4_19 * f4;
    unsigned __int128 t4 = (unsigned __int128)f0_2 * f4 + (unsigned __int128)f1_2 * f3 + (unsigned __int128)f2 * f2;

    uint64_t r0 = (uint64_t)t0 & M51; t1 += (uint64_t)(t0 >> 51);
    uint64_t r1 = (uint64_t)t1 & M51; t2 += (uint64_t)(t1 >> 51);
    uint64_t r2 = (uint64_t)t2 & M51; t3 += (uint64_t)(t2 >> 51);
    uint64_t r3 = (uint64_t)t3 & M51; t4 += (uint64_t)(t3 >> 51);
    uint64_t r4 = (uint64_t)t4 & M51;
    uint64_t c  = (uint64_t)(t4 >> 51);

    r0 += c * 19ULL;
    c = r0 >> 51; r0 &= M51;
    r1 += c;

    h[0] = r0; h[1] = r1; h[2] = r2; h[3] = r3; h[4] = r4;
}

static void fe_tobytes(uint8_t s[32], const fe h) {
    fe t;
    fe_copy(t, h);
    fe_reduce(t);
    /* Canonical subtraction of p = 2^255 - 19 if t >= p */
    uint64_t q = (t[0] + 19ULL) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;

    t[0] += 19ULL * q;
    uint64_t c = t[0] >> 51; t[0] &= M51; t[1] += c;
    c = t[1] >> 51; t[1] &= M51; t[2] += c;
    c = t[2] >> 51; t[2] &= M51; t[3] += c;
    c = t[3] >> 51; t[3] &= M51; t[4] += c;
    t[4] &= M51;

    uint64_t w0 = t[0] | (t[1] << 51);
    uint64_t w1 = (t[1] >> 13) | (t[2] << 38);
    uint64_t w2 = (t[2] >> 26) | (t[3] << 25);
    uint64_t w3 = (t[3] >> 39) | (t[4] << 12);
    for (int i = 0; i < 8; i++) {
        s[i]      = (uint8_t)(w0 >> (8 * i));
        s[8 + i]  = (uint8_t)(w1 >> (8 * i));
        s[16 + i] = (uint8_t)(w2 >> (8 * i));
        s[24 + i] = (uint8_t)(w3 >> (8 * i));
    }
}

static int fe_iszero(const fe f) {
    uint8_t s[32];
    fe_tobytes(s, f);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= s[i];
    return acc == 0;
}

static int fe_eq(const fe a, const fe b) {
    fe d;
    fe_sub(d, a, b);
    return fe_iszero(d);
}

static int fe_isnegative(const fe f) {
    uint8_t s[32];
    fe_tobytes(s, f);
    return (int)(s[0] & 1);
}

static void fe_frombytes_raw(fe h, const uint8_t s[32]) {
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    for (int i = 0; i < 8; i++) {
        w0 |= ((uint64_t)s[i]) << (8 * i);
        w1 |= ((uint64_t)s[8 + i]) << (8 * i);
        w2 |= ((uint64_t)s[16 + i]) << (8 * i);
        w3 |= ((uint64_t)s[24 + i]) << (8 * i);
    }
    h[0] = w0 & M51;
    h[1] = ((w0 >> 51) | (w1 << 13)) & M51;
    h[2] = ((w1 >> 38) | (w2 << 26)) & M51;
    h[3] = ((w2 >> 25) | (w3 << 39)) & M51;
    h[4] = (w3 >> 12) & ((1ULL << 51) - 1ULL);
}

/* Compute z^((p-5)/8) = z^(2^252 - 3) */
static void fe_pow22523(fe out, const fe z) {
    fe t0, t1, t2;
    fe_sq(t0, z);
    fe_sq(t1, t0); fe_sq(t1, t1);
    fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t0, t0);
    fe_mul(t0, t1, t0);
    fe_sq(t1, t0);
    for (int i = 1; i < 5; i++) fe_sq(t1, t1);
    fe_mul(t0, t1, t0);
    fe_sq(t1, t0);
    for (int i = 1; i < 10; i++) fe_sq(t1, t1);
    fe_mul(t1, t1, t0);
    fe_sq(t2, t1);
    for (int i = 1; i < 20; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t1, t1);
    for (int i = 1; i < 10; i++) fe_sq(t1, t1);
    fe_mul(t0, t1, t0);
    fe_sq(t1, t0);
    for (int i = 1; i < 50; i++) fe_sq(t1, t1);
    fe_mul(t1, t1, t0);
    fe_sq(t2, t1);
    for (int i = 1; i < 100; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t1, t1);
    for (int i = 1; i < 50; i++) fe_sq(t1, t1);
    fe_mul(t0, t1, t0);
    fe_sq(t0, t0);
    fe_sq(t0, t0);
    fe_mul(out, t0, z);
}

/* --------------------------------------------------------------------------
 * Scalar Arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
 * Exact 512-bit Barrett reduction verified against Python arbitrary precision.
 * -------------------------------------------------------------------------- */
static const uint64_t L_U64[4] = {
    0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL,
    0x0000000000000000ULL, 0x1000000000000000ULL
};
static const uint64_t MU_U64[5] = {
    0xed9ce5a30a2c131bULL, 0x2106215d086329a7ULL,
    0xffffffffffffffebULL, 0xffffffffffffffffULL,
    0x000000000000000fULL
};

static inline uint64_t load_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static int sc_is_canonical(const uint8_t s[32]) {
    uint64_t w[4];
    for (int i = 0; i < 4; i++) w[i] = load_le64(s + 8 * i);
    for (int i = 3; i >= 0; i--) {
        if (w[i] < L_U64[i]) return 1;
        if (w[i] > L_U64[i]) return 0;
    }
    return 0; /* equal to L -> non-canonical */
}

/* Reduce 512-bit little-endian X[8] modulo L into out[4] (< L). */
static void sc_reduce_u64(uint64_t out[4], const uint64_t x[8]) {
    /* x_hi = X >> 252 (5 words: bits 252..511 -> 260 bits) */
    uint64_t xhi[5];
    xhi[0] = (x[3] >> 60) | (x[4] << 4);
    xhi[1] = (x[4] >> 60) | (x[5] << 4);
    xhi[2] = (x[5] >> 60) | (x[6] << 4);
    xhi[3] = (x[6] >> 60) | (x[7] << 4);
    xhi[4] = (x[7] >> 60);

    /* prod = xhi * MU_U64 (10 words) */
    uint64_t prod[10] = {0};
    for (int i = 0; i < 5; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 5; j++) {
            unsigned __int128 t = (unsigned __int128)xhi[i] * MU_U64[j] + prod[i + j] + carry;
            prod[i + j] = (uint64_t)t;
            carry = t >> 64;
        }
        prod[i + 5] = (uint64_t)carry;
    }

    /* q = prod >> 260 (5 words; max bit length 260) */
    uint64_t q[5];
    q[0] = (prod[4] >> 4) | (prod[5] << 60);
    q[1] = (prod[5] >> 4) | (prod[6] << 60);
    q[2] = (prod[6] >> 4) | (prod[7] << 60);
    q[3] = (prod[7] >> 4) | (prod[8] << 60);
    q[4] = (prod[8] >> 4) | (prod[9] << 60);

    /* ql = (q * L) mod 2^320 (5 words sufficient since r = X - q*L < 3*L < 2^254) */
    uint64_t ql[5] = {0};
    for (int i = 0; i < 5; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4 && (i + j) < 5; j++) {
            unsigned __int128 t = (unsigned __int128)q[i] * L_U64[j] + ql[i + j] + carry;
            ql[i + j] = (uint64_t)t;
            carry = t >> 64;
        }
        if (i + 4 < 5) {
            ql[i + 4] += (uint64_t)carry;
        }
    }

    /* r = x[0..4] - ql[0..4] (exact non-negative < 3*L) */
    uint64_t r[5];
    unsigned __int128 borrow = 0;
    for (int i = 0; i < 5; i++) {
        unsigned __int128 sub = (unsigned __int128)ql[i] + borrow;
        if ((unsigned __int128)x[i] >= sub) {
            r[i] = (uint64_t)((unsigned __int128)x[i] - sub);
            borrow = 0;
        } else {
            r[i] = (uint64_t)(((unsigned __int128)1 << 64) + x[i] - sub);
            borrow = 1;
        }
    }

    /* At most 2 subtractions of L */
    for (int step = 0; step < 3; step++) {
        int ge = (r[4] > 0);
        if (!ge) {
            ge = 1;
            for (int i = 3; i >= 0; i--) {
                if (r[i] < L_U64[i]) { ge = 0; break; }
                if (r[i] > L_U64[i]) { ge = 1; break; }
            }
        }
        if (!ge) break;
        borrow = 0;
        for (int i = 0; i < 4; i++) {
            unsigned __int128 sub = (unsigned __int128)L_U64[i] + borrow;
            if ((unsigned __int128)r[i] >= sub) {
                r[i] = (uint64_t)((unsigned __int128)r[i] - sub);
                borrow = 0;
            } else {
                r[i] = (uint64_t)(((unsigned __int128)1 << 64) + r[i] - sub);
                borrow = 1;
            }
        }
        r[4] -= (uint64_t)borrow;
    }

    out[0] = r[0]; out[1] = r[1]; out[2] = r[2]; out[3] = r[3];
}

static void sc_reduce64(uint64_t out[4], const uint8_t in[64]) {
    uint64_t x[8];
    for (int i = 0; i < 8; i++) x[i] = load_le64(in + 8 * i);
    sc_reduce_u64(out, x);
}

/* acc = (acc + z128 * b256) mod L */
static void sc_muladd_128(uint64_t acc[4], const uint64_t z[2], const uint64_t b[4]) {
    uint64_t x[8] = {acc[0], acc[1], acc[2], acc[3], 0, 0, 0, 0};
    for (int i = 0; i < 2; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4; j++) {
            unsigned __int128 t = (unsigned __int128)z[i] * b[j] + x[i + j] + carry;
            x[i + j] = (uint64_t)t;
            carry = t >> 64;
        }
        for (int k = i + 4; carry && k < 8; k++) {
            unsigned __int128 t = (unsigned __int128)x[k] + carry;
            x[k] = (uint64_t)t;
            carry = t >> 64;
        }
    }
    sc_reduce_u64(acc, x);
}

/* --------------------------------------------------------------------------
 * Edwards25519 Point Arithmetic (Extended Coordinates X:Y:Z:T + Cached Points)
 * -------------------------------------------------------------------------- */
typedef struct {
    fe X, Y, Z, T;
} ge_p3;

typedef struct {
    fe YplusX, YminusX, Z2, T2d;
} ge_cached;

static inline void ge_p3_0(ge_p3 *h) {
    fe_0(h->X); fe_1(h->Y); fe_1(h->Z); fe_0(h->T);
}

static inline void ge_p3_to_cached(ge_cached *r, const ge_p3 *p) {
    fe_add(r->YplusX, p->Y, p->X);
    fe_sub(r->YminusX, p->Y, p->X);
    fe_add(r->Z2, p->Z, p->Z);
    fe_mul(r->T2d, p->T, FE_D2);
}

/* Complete twisted Edwards doubling (a = -1): 4M + 4S */
static inline void ge_p3_dbl(ge_p3 *r, const ge_p3 *p) {
    fe A, B, C, D, E, F, G, H, t0;
    fe_sq(A, p->X);
    fe_sq(B, p->Y);
    fe_sq(t0, p->Z); fe_add(C, t0, t0);
    fe_neg(D, A);
    fe_add(t0, p->X, p->Y); fe_sq(E, t0); fe_sub(E, E, A); fe_sub(E, E, B);
    fe_add(G, D, B);
    fe_sub(F, G, C);
    fe_sub(H, D, B);
    fe_mul(r->X, E, F);
    fe_mul(r->Y, G, H);
    fe_mul(r->T, E, H);
    fe_mul(r->Z, F, G);
}

/* Complete unified addition p + q_cached -> r: 8M (Hisil-Wong-Carter-Dawson 2008) */
static inline void ge_add_cached(ge_p3 *r, const ge_p3 *p, const ge_cached *q) {
    fe t0, t1, A, B, C, D, E, F, G, H;
    fe_sub(t0, p->Y, p->X);
    fe_mul(A, t0, q->YminusX);
    fe_add(t1, p->Y, p->X);
    fe_mul(B, t1, q->YplusX);
    fe_mul(C, p->T, q->T2d);
    fe_mul(D, p->Z, q->Z2);
    fe_sub(E, B, A);
    fe_sub(F, D, C);
    fe_add(G, D, C);
    fe_add(H, B, A);
    fe_mul(r->X, E, F);
    fe_mul(r->Y, G, H);
    fe_mul(r->T, E, H);
    fe_mul(r->Z, F, G);
}

static inline void ge_p3_add(ge_p3 *r, const ge_p3 *p, const ge_p3 *q) {
    ge_cached qc;
    ge_p3_to_cached(&qc, q);
    ge_add_cached(r, p, &qc);
}

static inline void ge_p3_neg(ge_p3 *r, const ge_p3 *p) {
    fe_neg(r->X, p->X);
    fe_copy(r->Y, p->Y);
    fe_copy(r->Z, p->Z);
    fe_neg(r->T, p->T);
}

static int ge_p3_is_identity(const ge_p3 *p) {
    return fe_iszero(p->X) && fe_eq(p->Y, p->Z);
}

/* Strict canonical RFC 8032 decoding:
 *   returns -1 if non-canonical (y >= p or -0),
 *   returns  0 if off-curve,
 *   returns  1 if valid canonical curve point. */
static int ge_frombytes_strict(ge_p3 *h, const uint8_t s[32]) {
    uint8_t ybytes[32];
    memcpy(ybytes, s, 32);
    int sign = (ybytes[31] >> 7) & 1;
    ybytes[31] &= 0x7f;

    /* Reject y >= 2^255 - 19 */
    if (ybytes[31] == 0x7f) {
        int all_ff = 1;
        for (int i = 1; i < 31; i++) {
            if (ybytes[i] != 0xff) { all_ff = 0; break; }
        }
        if (all_ff && ybytes[0] >= 0xed) return -1;
    }

    fe y, y2, u, v, v3, uv7, x, vx2, neg_u, one;
    fe_1(one);
    fe_frombytes_raw(y, ybytes);
    fe_sq(y2, y);
    fe_sub(u, y2, one);
    fe_mul(v, y2, FE_D);
    fe_add(v, v, one);

    /* v3 = v^3, uv7 = u * v^7 */
    fe v2, v4;
    fe_sq(v2, v);
    fe_mul(v3, v2, v);
    fe_sq(v4, v2);
    fe_mul(uv7, u, v3);
    fe_mul(uv7, uv7, v4);

    fe_pow22523(x, uv7);
    fe_mul(x, x, u);
    fe_mul(x, x, v3);

    fe_sq(vx2, x);
    fe_mul(vx2, vx2, v);
    if (!fe_eq(vx2, u)) {
        fe_neg(neg_u, u);
        if (!fe_eq(vx2, neg_u)) return 0;
        fe_mul(x, x, FE_SQRTM1);
    }

    if (fe_iszero(x)) {
        if (sign == 1) return -1; /* non-canonical -0 */
    } else if (fe_isnegative(x) != sign) {
        fe_neg(x, x);
    }

    fe_copy(h->X, x);
    fe_copy(h->Y, y);
    fe_1(h->Z);
    fe_mul(h->T, x, y);
    return 1;
}

/* Mathematically prove 8 * A != O (rejects all 8 small-order torsion points). */
static int ge_is_small_order(const ge_p3 *A) {
    ge_p3 t;
    ge_p3_dbl(&t, A);
    ge_p3_dbl(&t, &t);
    ge_p3_dbl(&t, &t);
    return ge_p3_is_identity(&t);
}

/* 4-bit Fixed-Base Precomputed Table for Basepoint B: 64 windows x 16 entries */
static ge_cached BASE_TABLE[64][16];
static int BASE_TABLE_INIT = 0;

static void init_base_table(void) {
    if (BASE_TABLE_INIT) return;
    ge_p3 cur;
    fe_copy(cur.X, FE_BX);
    fe_copy(cur.Y, FE_BY);
    fe_1(cur.Z);
    fe_copy(cur.T, FE_BT);

    for (int w = 0; w < 64; w++) {
        ge_p3 acc;
        ge_p3_0(&acc);
        ge_p3_to_cached(&BASE_TABLE[w][0], &acc);
        ge_cached cur_c;
        ge_p3_to_cached(&cur_c, &cur);
        for (int k = 1; k < 16; k++) {
            ge_add_cached(&acc, &acc, &cur_c);
            ge_p3_to_cached(&BASE_TABLE[w][k], &acc);
        }
        /* Advance cur by 2^4 */
        for (int b = 0; b < 4; b++) ge_p3_dbl(&cur, &cur);
    }
    BASE_TABLE_INIT = 1;
}

static void ge_scalarmult_base(ge_p3 *out, const uint64_t s[4]) {
    init_base_table();
    ge_p3_0(out);
    for (int w = 0; w < 64; w++) {
        uint32_t nibble = (uint32_t)((s[w >> 4] >> ((w & 15) * 4)) & 0xfULL);
        if (nibble) {
            ge_add_cached(out, out, &BASE_TABLE[w][nibble]);
        }
    }
}

static void ge_scalarmult_var(ge_p3 *out, const ge_p3 *P, const uint64_t s[4], int max_bits) {
    ge_cached tbl[16];
    ge_p3 acc;
    ge_p3_0(&acc);
    ge_p3_to_cached(&tbl[0], &acc);
    ge_cached pc;
    ge_p3_to_cached(&pc, P);
    for (int k = 1; k < 16; k++) {
        ge_add_cached(&acc, &acc, &pc);
        ge_p3_to_cached(&tbl[k], &acc);
    }
    ge_p3_0(out);
    int top_w = (max_bits + 3) / 4 - 1;
    int started = 0;
    for (int w = top_w; w >= 0; w--) {
        if (started) {
            ge_p3_dbl(out, out); ge_p3_dbl(out, out);
            ge_p3_dbl(out, out); ge_p3_dbl(out, out);
        }
        uint32_t nibble = (uint32_t)((s[w >> 4] >> ((w & 15) * 4)) & 0xfULL);
        if (nibble) {
            ge_add_cached(out, out, &tbl[nibble]);
            started = 1;
        }
    }
}

/* Extract w-bit window at bit offset `bit` from 4-word scalar s[4]. */
static inline uint32_t scalar_window(const uint64_t *s, int nwords, int bit, int w) {
    int wi = bit >> 6;
    int bo = bit & 63;
    uint64_t mask = (1ULL << w) - 1ULL;
    uint64_t v = (wi < nwords) ? (s[wi] >> bo) : 0ULL;
    if (bo + w > 64 && (wi + 1) < nwords) {
        v |= s[wi + 1] << (64 - bo);
    }
    return (uint32_t)(v & mask);
}

/* Allocate checked memory helper */
static void *xmalloc(size_t sz) { return sz ? malloc(sz) : NULL; }
static void *xcalloc(size_t n, size_t sz) { return (n && sz) ? calloc(n, sz) : NULL; }

/*
 * Pippenger Bucketed Multi-Scalar Multiplication:
 *   Computes sum_{i=0}^{count-1} scalars[i] * points[i]
 *   where each scalar has `scalar_bits` bits (128 for z_i*R_i, 256 for c_k*A_k).
 * Returns 1 on success, 0 on OOM.
 */
static int ge_pippenger_msm(
    ge_p3 *out,
    const ge_cached *points,
    const uint64_t *scalars, /* flat array: count * nwords */
    int nwords,
    int scalar_bits,
    size_t count
) {
    ge_p3_0(out);
    if (count == 0) return 1;

    int w;
    if (count < 24) w = 4;
    else if (count < 96) w = 5;
    else if (count < 384) w = 6;
    else if (count < 1536) w = 7;
    else w = 8;

    int num_buckets = (1 << w) - 1;
    ge_p3 *buckets = (ge_p3 *)xmalloc((size_t)num_buckets * sizeof(ge_p3));
    uint8_t *used = (uint8_t *)xmalloc((size_t)num_buckets);
    if (!buckets || !used) {
        free(buckets);
        free(used);
        return 0;
    }
    int num_windows = (scalar_bits + w - 1) / w;

    int started = 0;
    for (int win = num_windows - 1; win >= 0; win--) {
        if (started) {
            for (int d = 0; d < w; d++) ge_p3_dbl(out, out);
        }
        memset(used, 0, (size_t)num_buckets);
        int bit = win * w;

        for (size_t i = 0; i < count; i++) {
            uint32_t digit = scalar_window(scalars + i * (size_t)nwords, nwords, bit, w);
            if (digit == 0) continue;
            uint32_t bi = digit - 1;
            if (!used[bi]) {
                /* First hit in bucket: initialize directly via identity + cached */
                ge_p3_0(&buckets[bi]);
                ge_add_cached(&buckets[bi], &buckets[bi], &points[i]);
                used[bi] = 1;
            } else {
                ge_add_cached(&buckets[bi], &buckets[bi], &points[i]);
            }
        }

        /* Bucket triangle summation: sum_{b=1..B} b * buckets[b-1] */
        ge_p3 running, win_sum;
        int has_running = 0, has_win = 0;
        for (int bi = num_buckets - 1; bi >= 0; bi--) {
            if (used[bi]) {
                if (!has_running) {
                    running = buckets[bi];
                    has_running = 1;
                } else {
                    ge_p3_add(&running, &running, &buckets[bi]);
                }
            }
            if (has_running) {
                if (!has_win) {
                    win_sum = running;
                    has_win = 1;
                } else {
                    ge_p3_add(&win_sum, &win_sum, &running);
                }
            }
        }
        if (has_win) {
            if (!started) {
                *out = win_sum;
                started = 1;
            } else {
                ge_p3_add(out, out, &win_sum);
            }
        }
    }

    free(buckets);
    free(used);
    return 1;
}

/* --------------------------------------------------------------------------
 * Strict Single-Signature & Batched Ed25519 Verification
 * -------------------------------------------------------------------------- */
typedef struct {
    const uint8_t *msg; /* 80 bytes */
    const uint8_t *pub; /* 32 bytes */
    const uint8_t *sig; /* 64 bytes */
} SigItem;

static void compute_ed25519_h(uint64_t h_out[4], const SigItem *item) {
    uint8_t hbuf[32 + 32 + 80];
    memcpy(hbuf, item->sig, 32);      /* R */
    memcpy(hbuf + 32, item->pub, 32); /* A */
    memcpy(hbuf + 64, item->msg, 80); /* M (80 bytes) */
    uint8_t digest[64];
    SHA512(hbuf, sizeof(hbuf), digest);
    sc_reduce64(h_out, digest);
}

static int verify_single_strict(const SigItem *item, const char **err_out) {
    ge_p3 A, R;
    int dec_a = ge_frombytes_strict(&A, item->pub);
    if (dec_a < 0 || (dec_a == 1 && ge_is_small_order(&A))) {
        *err_out = "SMALL_ORDER_OR_NONCANONICAL_PUBKEY";
        return 0;
    }
    if (dec_a == 0) {
        *err_out = "ED25519_SIG_INVALID";
        return 0;
    }
    if (!sc_is_canonical(item->sig + 32) || ge_frombytes_strict(&R, item->sig) != 1) {
        *err_out = "ED25519_SIG_INVALID";
        return 0;
    }
    uint64_t s[4], h[4];
    for (int i = 0; i < 4; i++) s[i] = load_le64(item->sig + 32 + 8 * i);
    compute_ed25519_h(h, item);

    /* RFC 8032 §5.1.7 / ZIP-215 cofactored verification: 8 * (S*B - h*A - R) == O.
     * Multiplying by cofactor 8 projects onto prime-order subgroup E[L], eliminating
     * all torsion cancellation and mixed-order mod-L inconsistencies (B1/B2). */
    ge_p3 sB, hA, rhs, neg_rhs, diff, diff8;
    ge_scalarmult_base(&sB, s);
    ge_scalarmult_var(&hA, &A, h, 253);
    ge_p3_add(&rhs, &R, &hA);
    ge_p3_neg(&neg_rhs, &rhs);
    ge_p3_add(&diff, &sB, &neg_rhs);
    ge_p3_dbl(&diff8, &diff);
    ge_p3_dbl(&diff8, &diff8);
    ge_p3_dbl(&diff8, &diff8);
    if (!ge_p3_is_identity(&diff8)) {
        *err_out = "ED25519_SIG_INVALID";
        return 0;
    }
    return 1;
}

/* Open-addressed pubkey deduplication entry */
typedef struct {
    uint8_t pub[32];
    ge_cached A_cached;
    ge_p3 A_p3;
    uint64_t coeff[4];
    int used;
} PubBucket;

static inline uint64_t pub_hash64(const uint8_t pub[32]) {
    uint64_t h = load_le64(pub) ^ load_le64(pub + 8) ^ load_le64(pub + 16) ^ load_le64(pub + 24);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

/*
 * Verify slice [lo, hi) using 128-bit CSPRNG randomized Pippenger batching.
 * Returns:
 *   1 if entire slice is strictly valid;
 *   0 if any record fails (sets *fail_idx and *err_out if structural/small-order
 *     error hit directly, or *fail_idx = -1 to trigger deterministic bisection).
 */
static int verify_batch_slice(
    const SigItem *items,
    size_t lo,
    size_t hi,
    int *direct_fail_idx,
    const char **direct_err
) {
    size_t m = hi - lo;
    *direct_fail_idx = -1;
    *direct_err = "ED25519_SIG_INVALID";

    if (m <= 4) {
        for (size_t i = lo; i < hi; i++) {
            const char *e = NULL;
            if (!verify_single_strict(&items[i], &e)) {
                *direct_fail_idx = (int)i;
                *direct_err = e;
                return 0;
            }
        }
        return 1;
    }

    /* Power-of-2 hash table >= 2*m for O(1) pubkey deduplication */
    size_t cap = 8;
    while (cap < m * 2) cap <<= 1;
    PubBucket *ht = (PubBucket *)xcalloc(cap, sizeof(PubBucket));
    ge_cached *R_pts = (ge_cached *)xmalloc(m * sizeof(ge_cached));
    uint64_t *z_scalars = (uint64_t *)xmalloc(m * 2 * sizeof(uint64_t));
    size_t *uniq_slots = (size_t *)xmalloc(m * sizeof(size_t));
    if (!ht || !R_pts || !z_scalars || !uniq_slots) {
        free(ht); free(R_pts); free(z_scalars); free(uniq_slots);
        *direct_fail_idx = (int)lo;
        *direct_err = "OOM";
        return 0;
    }
    size_t uniq_count = 0;

    /* Fill fresh uniform non-zero 128-bit CSPRNG weights via OpenSSL RAND_bytes */
    if (RAND_bytes((unsigned char *)z_scalars, (int)(m * 2 * sizeof(uint64_t))) != 1) {
        free(ht); free(R_pts); free(z_scalars); free(uniq_slots);
        *direct_fail_idx = (int)lo;
        *direct_err = "CSPRNG_FAILURE";
        return 0;
    }

    uint64_t s_sum[4] = {0, 0, 0, 0};
    int structural_ok = 1;

    for (size_t j = 0; j < m; j++) {
        size_t idx = lo + j;
        const SigItem *it = &items[idx];
        uint64_t *zj = z_scalars + 2 * j;
        while (zj[0] == 0ULL && zj[1] == 0ULL) {
            if (RAND_bytes((unsigned char *)zj, 16) != 1) {
                *direct_fail_idx = (int)idx;
                *direct_err = "CSPRNG_FAILURE";
                structural_ok = 0;
                break;
            }
        }
        if (!structural_ok) break;

        /* 1. Lookup or strictly decode + small-order check pubkey A_i */
        size_t mask = cap - 1;
        size_t slot = (size_t)(pub_hash64(it->pub) & mask);
        while (ht[slot].used && memcmp(ht[slot].pub, it->pub, 32) != 0) {
            slot = (slot + 1) & mask;
        }
        if (!ht[slot].used) {
            ge_p3 A;
            int dec_a = ge_frombytes_strict(&A, it->pub);
            if (dec_a < 0 || (dec_a == 1 && ge_is_small_order(&A))) {
                *direct_fail_idx = (int)idx;
                *direct_err = "SMALL_ORDER_OR_NONCANONICAL_PUBKEY";
                structural_ok = 0;
                break;
            }
            if (dec_a == 0) {
                *direct_fail_idx = (int)idx;
                *direct_err = "ED25519_SIG_INVALID";
                structural_ok = 0;
                break;
            }
            memcpy(ht[slot].pub, it->pub, 32);
            ht[slot].A_p3 = A;
            ge_p3_to_cached(&ht[slot].A_cached, &A);
            ht[slot].used = 1;
            uniq_slots[uniq_count++] = slot;
        }

        /* 2. Strict canonical S < L and strict canonical R decode */
        if (!sc_is_canonical(it->sig + 32)) {
            *direct_fail_idx = (int)idx;
            *direct_err = "ED25519_SIG_INVALID";
            structural_ok = 0;
            break;
        }
        ge_p3 R;
        if (ge_frombytes_strict(&R, it->sig) != 1) {
            *direct_fail_idx = (int)idx;
            *direct_err = "ED25519_SIG_INVALID";
            structural_ok = 0;
            break;
        }
        ge_p3_to_cached(&R_pts[j], &R);

        /* 3. Accumulate s_sum += z_j * S_j (mod L) and c_k += z_j * h_j (mod L) */
        uint64_t S_j[4], h_j[4];
        for (int w = 0; w < 4; w++) S_j[w] = load_le64(it->sig + 32 + 8 * w);
        sc_muladd_128(s_sum, zj, S_j);
        compute_ed25519_h(h_j, it);
        sc_muladd_128(ht[slot].coeff, zj, h_j);
    }

    int batch_valid = 0;
    if (structural_ok) {
        /* Compute LHS = s_sum * B */
        ge_p3 lhs, sumR, sumA, rhs, neg_rhs, diff, diff8;
        ge_scalarmult_base(&lhs, s_sum);

        /* Compute sumR = Pippenger(z_j * R_j, 128-bit scalars) */
        int msm_ok = ge_pippenger_msm(&sumR, R_pts, z_scalars, 2, 128, m);

        /* Compute sumA = sum_k (c_k * A_k) */
        if (msm_ok) {
            if (uniq_count == 1) {
                PubBucket *b0 = &ht[uniq_slots[0]];
                ge_scalarmult_var(&sumA, &b0->A_p3, b0->coeff, 253);
            } else {
                ge_cached *A_pts = (ge_cached *)xmalloc(uniq_count * sizeof(ge_cached));
                uint64_t *A_sc = (uint64_t *)xmalloc(uniq_count * 4 * sizeof(uint64_t));
                if (!A_pts || !A_sc) {
                    free(A_pts); free(A_sc);
                    msm_ok = 0;
                    *direct_fail_idx = (int)lo;
                    *direct_err = "OOM";
                } else {
                    for (size_t k = 0; k < uniq_count; k++) {
                        PubBucket *bk = &ht[uniq_slots[k]];
                        A_pts[k] = bk->A_cached;
                        memcpy(A_sc + 4 * k, bk->coeff, 32);
                    }
                    msm_ok = ge_pippenger_msm(&sumA, A_pts, A_sc, 4, 253, uniq_count);
                    free(A_pts);
                    free(A_sc);
                }
            }
        }

        if (msm_ok) {
            /* ZIP-215 / RFC 8032 §5.1.7 cofactored batch equation:
             * 8 * (s_sum*B - sum(z_j*R_j) - sum(c_k*A_k)) == O. */
            ge_p3_add(&rhs, &sumR, &sumA);
            ge_p3_neg(&neg_rhs, &rhs);
            ge_p3_add(&diff, &lhs, &neg_rhs);
            ge_p3_dbl(&diff8, &diff);
            ge_p3_dbl(&diff8, &diff8);
            ge_p3_dbl(&diff8, &diff8);
            batch_valid = ge_p3_is_identity(&diff8);
        }
    }

    free(ht);
    free(R_pts);
    free(z_scalars);
    free(uniq_slots);
    return batch_valid;
}

/* Fail-closed recursive bisection guaranteeing exact lowest fail_index parity.
 * NEVER fails open: if a parent batch fails and children disagree, falls back to
 * a deterministic linear verify_single_strict scan and fails closed if still unresolved. */
static int find_first_invalid_sig(const SigItem *items, size_t lo, size_t hi, const char **err_out) {
    int direct_idx = -1;
    const char *direct_err = "ED25519_SIG_INVALID";
    if (verify_batch_slice(items, lo, hi, &direct_idx, &direct_err)) {
        return -1;
    }
    if (hi - lo <= 4) {
        *err_out = direct_err;
        return (direct_idx >= 0) ? direct_idx : (int)lo;
    }
    /* Always inspect left half first so lowest failing index is guaranteed exact */
    size_t mid = lo + (hi - lo) / 2;
    int left_fail = find_first_invalid_sig(items, lo, mid, err_out);
    if (left_fail >= 0) return left_fail;
    int right_fail = find_first_invalid_sig(items, mid, hi, err_out);
    if (right_fail >= 0) return right_fail;

    /* Fail-closed defense-in-depth linear fallback (closes B3) */
    for (size_t i = lo; i < hi; i++) {
        const char *e = NULL;
        if (!verify_single_strict(&items[i], &e)) {
            *err_out = e;
            return (int)i;
        }
    }
    *err_out = "BATCH_VERIFICATION_INCONSISTENCY_FAIL_CLOSED";
    return (int)lo;
}

/* --------------------------------------------------------------------------
 * O(log N) Streaming RFC 6962 Stack Merkle Tree (Zero Heap Leaves Array)
 * -------------------------------------------------------------------------- */
typedef struct {
    uint8_t stack[32][32];
    uint32_t count;
} Rfc6962Frontier;

static inline void merkle_push(Rfc6962Frontier *f, const uint8_t leaf[32]) {
    uint8_t cur[32];
    memcpy(cur, leaf, 32);
    uint32_t idx = f->count;
    int level = 0;
    uint8_t buf[65];
    buf[0] = 0x01;
    while ((idx & 1U) == 1U) {
        memcpy(buf + 1, f->stack[level], 32);
        memcpy(buf + 33, cur, 32);
        SHA256(buf, 65, cur);
        idx >>= 1;
        level++;
    }
    memcpy(f->stack[level], cur, 32);
    f->count++;
}

static inline void merkle_finalize(const Rfc6962Frontier *f, uint8_t out[32]) {
    if (f->count == 0) {
        SHA256(NULL, 0, out);
        return;
    }
    uint32_t idx = f->count;
    int level = 0;
    int has_acc = 0;
    uint8_t acc[32];
    uint8_t buf[65];
    buf[0] = 0x01;
    while (idx > 0) {
        if (idx & 1U) {
            if (!has_acc) {
                memcpy(acc, f->stack[level], 32);
                has_acc = 1;
            } else {
                /* RFC 6962: older (left) subtree is stack[level], newer (right) is acc */
                memcpy(buf + 1, f->stack[level], 32);
                memcpy(buf + 33, acc, 32);
                SHA256(buf, 65, acc);
            }
        }
        idx >>= 1;
        level++;
    }
    memcpy(out, acc, 32);
}

/* --------------------------------------------------------------------------
 * TBLK1 Audit Block Verifier & Timing Harness
 * -------------------------------------------------------------------------- */
static inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static double get_cpu_ms(void) {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (double)ru.ru_utime.tv_sec * 1000.0 + (double)ru.ru_utime.tv_usec / 1000.0
         + (double)ru.ru_stime.tv_sec * 1000.0 + (double)ru.ru_stime.tv_usec / 1000.0;
}

static double get_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

typedef struct {
    int valid;
    const char *error_code;
    int fail_index;
    uint8_t root[32];
    int has_root;
    int records_checked;
} VerifyRes;

static VerifyRes verify_block(const uint8_t *data, size_t len) {
    VerifyRes res = {0, "UNKNOWN", -1, {0}, 0, 0};
    if (len < 48 || memcmp(data, "TBLK1\0\0\0", 8) != 0) {
        res.error_code = "INVALID_HEADER";
        return res;
    }
    uint32_t n = read_le32(data + 8);
    int64_t max_skew = (int64_t)read_le32(data + 12);
    const uint8_t *expected_root = data + 16;
    if (n == 0 || n > 65536) {
        res.error_code = "INVALID_RECORD_COUNT";
        return res;
    }

    SigItem *sigs = (SigItem *)malloc((size_t)n * sizeof(SigItem));
    if (!sigs) {
        res.error_code = "OOM";
        return res;
    }

    Rfc6962Frontier merkle;
    merkle.count = 0;

    uint8_t prev_hash[32] = {0};
    int64_t prev_ts = 0;
    size_t off = 48;
    uint8_t leaf_buf[129];
    leaf_buf[0] = 0x00;

    /* Single cache-hot pass: parse + chain/seq/ts + payload SHA256 + streaming RFC 6962 Merkle */
    for (uint32_t i = 0; i < n; i++) {
        if (off + 180 > len) {
            res.error_code = "TRUNCATED_RECORD";
            res.fail_index = (int)i;
            goto done;
        }
        const uint8_t *rec = data + off;
        uint64_t seq = load_le64(rec);
        int64_t ts = (int64_t)load_le64(rec + 8);
        const uint8_t *rec_prev = rec + 16;
        const uint8_t *rec_hash = rec + 48;
        const uint8_t *pub = rec + 80;
        const uint8_t *sig = rec + 112;
        uint32_t plen = read_le32(rec + 176);
        off += 180;
        if (plen > 4096 || off + plen > len) {
            res.error_code = "TRUNCATED_PAYLOAD";
            res.fail_index = (int)i;
            goto done;
        }
        const uint8_t *payload = data + off;
        off += plen;

        if (seq != (uint64_t)i) {
            res.error_code = "SEQ_MONOTONIC_VIOLATION";
            res.fail_index = (int)i;
            goto done;
        }
        if (memcmp(rec_prev, prev_hash, 32) != 0) {
            res.error_code = "CHAIN_FORK_MISMATCH";
            res.fail_index = (int)i;
            goto done;
        }
        if (i > 0 && ((__int128)ts < (__int128)prev_ts - (__int128)max_skew)) {
            res.error_code = "TIMESTAMP_ROLLBACK";
            res.fail_index = (int)i;
            goto done;
        }

        uint8_t calc[32];
        SHA256(payload, plen, calc);
        if (memcmp(calc, rec_hash, 32) != 0) {
            res.error_code = "PAYLOAD_HASH_MISMATCH";
            res.fail_index = (int)i;
            goto done;
        }

        memcpy(prev_hash, rec_hash, 32);
        prev_ts = ts;

        memcpy(leaf_buf + 1, rec_hash, 32);
        memcpy(leaf_buf + 33, pub, 32);
        memcpy(leaf_buf + 65, sig, 64);
        uint8_t leaf_h[32];
        SHA256(leaf_buf, 129, leaf_h);
        merkle_push(&merkle, leaf_h);

        sigs[i].msg = rec;
        sigs[i].pub = pub;
        sigs[i].sig = sig;
    }

    if (off != len) {
        res.error_code = "TRAILING_BYTES";
        goto done;
    }

    merkle_finalize(&merkle, res.root);
    res.has_root = 1;
    if (memcmp(res.root, expected_root, 32) != 0) {
        res.error_code = "MERKLE_ROOT_MISMATCH";
        goto done;
    }

    /* Phase 2: 128-bit CSPRNG Pippenger Batch Ed25519 + Fail-Closed Bisection */
    const char *sig_err = "OK";
    int fail_idx = find_first_invalid_sig(sigs, 0, n, &sig_err);
    if (fail_idx >= 0) {
        res.error_code = sig_err;
        res.fail_index = fail_idx;
        goto done;
    }

    res.valid = 1;
    res.error_code = "OK";
    res.records_checked = (int)n;

done:
    free(sigs);
    return res;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: testied_fast_verifier <block.tblk> [iters]\n");
        return 2;
    }
    init_base_table();
    uint8_t warmup_h[32];
    SHA256((const uint8_t *)"", 0, warmup_h);

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("fopen"); return 2; }
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
    if (!buf || fread(buf, 1, (size_t)fsz, fp) != (size_t)fsz) {
        fclose(fp); free(buf); return 2;
    }
    fclose(fp);

    int iters = (argc >= 3) ? atoi(argv[2]) : 1;
    if (iters < 1) iters = 1;

    double w0 = get_wall_ms();
    double c0 = get_cpu_ms();
    VerifyRes last = {0};
    for (int it = 0; it < iters; it++) {
        last = verify_block(buf, (size_t)fsz);
    }
    double c1 = get_cpu_ms();
    double w1 = get_wall_ms();

    char hexroot[65] = "";
    if (last.has_root) {
        for (int i = 0; i < 32; i++) sprintf(hexroot + i * 2, "%02x", last.root[i]);
        hexroot[64] = '\0';
    }
    printf("{\"valid\":%s,\"error_code\":\"%s\",\"fail_index\":%d,\"merkle_root_hex\":\"%s\",\"records_checked\":%d,\"cpu_ms\":%.4f,\"wall_ms\":%.4f,\"engine\":\"testied-c11-zip215-pippenger-v2\",\"openssl_version\":\"%s\"}\n",
           last.valid ? "true" : "false",
           last.error_code,
           last.fail_index,
           hexroot,
           last.records_checked,
           (c1 - c0) / (double)iters,
           (w1 - w0) / (double)iters,
           OPENSSL_VERSION_TEXT);
    free(buf);
    return 0;
}
