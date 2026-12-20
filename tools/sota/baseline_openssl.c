#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/sha.h>

/* Exact 8 canonical small-order torsion points on Edwards25519 (verified mathematically). */
static const uint8_t SMALL_ORDER_PUBS[8][32] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80},
    {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x05},
    {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x85},
    {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a},
    {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0xfa},
    {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f}
};

static int is_small_order_or_noncanonical(const uint8_t pub[32]) {
    if ((pub[31] & 0x7f) == 0x7f) {
        int all_ff = 1;
        for (int i = 1; i < 31; i++) {
            if (pub[i] != 0xff) { all_ff = 0; break; }
        }
        if (all_ff && pub[0] >= 0xed) return 1;
        /* Reject x = 0 with sign bit set at y = p - 1 (ecff...ffff) */
        if (all_ff && pub[0] == 0xec && (pub[31] & 0x80)) return 1;
    }
    if (pub[0] == 0x01 && pub[31] == 0x80) {
        int all_zero = 1;
        for (int i = 1; i < 31; i++) {
            if (pub[i] != 0) { all_zero = 0; break; }
        }
        if (all_zero) return 1;
    }
    for (int i = 0; i < 8; i++) {
        if (memcmp(pub, SMALL_ORDER_PUBS[i], 32) == 0) return 1;
    }
    return 0;
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static size_t largest_pow2_lt(size_t n) {
    size_t k = 1;
    while ((k << 1) < n) k <<= 1;
    return k;
}

static void rfc6962_root(const uint8_t (*leaves)[32], size_t n, uint8_t out[32]) {
    if (n == 0) {
        SHA256(NULL, 0, out);
        return;
    }
    if (n == 1) {
        memcpy(out, leaves[0], 32);
        return;
    }
    size_t k = largest_pow2_lt(n);
    uint8_t buf[65];
    buf[0] = 0x01;
    rfc6962_root(leaves, k, buf + 1);
    rfc6962_root(leaves + k, n - k, buf + 33);
    SHA256(buf, 65, out);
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

typedef struct {
    const uint8_t *msg;
    const uint8_t *pub;
    const uint8_t *sig;
} SigRef;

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

    uint8_t (*leaves)[32] = (uint8_t (*)[32])malloc((size_t)n * 32);
    SigRef *sigs = (SigRef *)malloc((size_t)n * sizeof(SigRef));
    if (!leaves || !sigs) {
        free(leaves); free(sigs);
        res.error_code = "OOM";
        return res;
    }

    uint8_t prev_hash[32] = {0};
    int64_t prev_ts = 0;
    size_t off = 48;
    uint8_t leaf_buf[129];
    leaf_buf[0] = 0x00;

    for (uint32_t i = 0; i < n; i++) {
        if (off + 180 > len) {
            res.error_code = "TRUNCATED_RECORD";
            res.fail_index = (int)i;
            goto done;
        }
        const uint8_t *rec = data + off;
        uint64_t seq = read_le64(rec);
        int64_t ts = (int64_t)read_le64(rec + 8);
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
        SHA256(leaf_buf, 129, leaves[i]);

        sigs[i].msg = rec;
        sigs[i].pub = pub;
        sigs[i].sig = sig;
    }

    if (off != len) {
        res.error_code = "TRAILING_BYTES";
        goto done;
    }

    rfc6962_root(leaves, n, res.root);
    res.has_root = 1;
    if (memcmp(res.root, expected_root, 32) != 0) {
        res.error_code = "MERKLE_ROOT_MISMATCH";
        goto done;
    }

    /* Open-addressed hash-map EVP_PKEY cache (closes F2: ~100% cache hit for K >= 2) */
    size_t hcap = 16;
    while (hcap < (size_t)n * 2) hcap <<= 1;
    typedef struct {
        uint8_t pub[32];
        EVP_PKEY *pkey;
        int used;
    } PKeySlot;
    PKeySlot *pmap = (PKeySlot *)calloc(hcap, sizeof(PKeySlot));
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!pmap || !mctx) {
        free(pmap);
        if (mctx) EVP_MD_CTX_free(mctx);
        res.error_code = "OOM";
        goto done;
    }

    int sig_failed = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (is_small_order_or_noncanonical(sigs[i].pub)) {
            res.error_code = "SMALL_ORDER_OR_NONCANONICAL_PUBKEY";
            res.fail_index = (int)i;
            sig_failed = 1;
            break;
        }
        uint64_t h = read_le64(sigs[i].pub) ^ read_le64(sigs[i].pub + 8)
                   ^ read_le64(sigs[i].pub + 16) ^ read_le64(sigs[i].pub + 24);
        h ^= h >> 33; h *= 0xff51afd7ed558ccdULL; h ^= h >> 33;
        size_t mask = hcap - 1;
        size_t slot = (size_t)(h & mask);
        while (pmap[slot].used && memcmp(pmap[slot].pub, sigs[i].pub, 32) != 0) {
            slot = (slot + 1) & mask;
        }
        if (!pmap[slot].used) {
            EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, sigs[i].pub, 32);
            if (!pk) {
                res.error_code = "ED25519_SIG_INVALID";
                res.fail_index = (int)i;
                sig_failed = 1;
                break;
            }
            memcpy(pmap[slot].pub, sigs[i].pub, 32);
            pmap[slot].pkey = pk;
            pmap[slot].used = 1;
        }
        EVP_MD_CTX_reset(mctx);
        int ok = (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pmap[slot].pkey) == 1) &&
                 (EVP_DigestVerify(mctx, sigs[i].sig, 64, sigs[i].msg, 80) == 1);
        if (!ok) {
            res.error_code = "ED25519_SIG_INVALID";
            res.fail_index = (int)i;
            sig_failed = 1;
            break;
        }
    }
    for (size_t s = 0; s < hcap; s++) {
        if (pmap[s].used && pmap[s].pkey) EVP_PKEY_free(pmap[s].pkey);
    }
    free(pmap);
    EVP_MD_CTX_free(mctx);
    if (sig_failed) goto done;

    res.valid = 1;
    res.error_code = "OK";
    res.records_checked = (int)n;

done:
    free(leaves);
    free(sigs);
    return res;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: baseline_openssl <block.tblk> [iters]\n");
        return 2;
    }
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

    uint8_t warmup_h[32];
    SHA256((const uint8_t *)"", 0, warmup_h);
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
    printf("{\"valid\":%s,\"error_code\":\"%s\",\"fail_index\":%d,\"merkle_root_hex\":\"%s\",\"records_checked\":%d,\"cpu_ms\":%.4f,\"wall_ms\":%.4f,\"engine\":\"openssl-c11-evp-hashmap\",\"openssl_version\":\"%s\"}\n",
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
