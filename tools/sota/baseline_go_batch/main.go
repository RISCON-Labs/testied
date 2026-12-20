package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"syscall"
	"time"

	"filippo.io/edwards25519"
	"github.com/hdevalence/ed25519consensus"
)

// Independent upstream external batch baseline (closes F1):
// Uses github.com/hdevalence/ed25519consensus v0.2.0 + filippo.io/edwards25519 v1.2.0
// (Zcash ZIP-215 / IETF RFC 8032 §5.1.7 cofactored batch verification).

var smallOrderPubkeys = [][32]byte{
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80},
	{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

func isSmallOrderOrNonCanonicalPub(pub []byte) bool {
	if len(pub) != 32 {
		return true
	}
	// Reject y >= 2^255 - 19
	top := pub[31] & 0x7f
	if top == 0x7f {
		allFF := true
		for i := 1; i < 31; i++ {
			if pub[i] != 0xff {
				allFF = false
				break
			}
		}
		if allFF && pub[0] >= 0xed {
			return true
		}
		// Reject x = 0 with sign bit set at y = p - 1 (ecff...ffff)
		if allFF && pub[0] == 0xec && (pub[31]&0x80) != 0 {
			return true
		}
	}
	// Reject x = 0 with sign bit set at y = 1 (0100...0080)
	if pub[0] == 0x01 && pub[31] == 0x80 {
		allZero := true
		for i := 1; i < 31; i++ {
			if pub[i] != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return true
		}
	}
	for i := range smallOrderPubkeys {
		if bytes.Equal(pub, smallOrderPubkeys[i][:]) {
			return true
		}
	}
	return false
}

// Strict canonical R check (y < p and no -0 sign bit on x = 0, matching RFC 8032).
func isNonCanonicalPointBytes(b []byte) bool {
	if len(b) != 32 {
		return true
	}
	top := b[31] & 0x7f
	if top == 0x7f {
		allFF := true
		for i := 1; i < 31; i++ {
			if b[i] != 0xff {
				allFF = false
				break
			}
		}
		if allFF && b[0] >= 0xed {
			return true
		}
		if allFF && b[0] == 0xec && (b[31]&0x80) != 0 {
			return true
		}
	}
	if b[0] == 0x01 && b[31] == 0x80 {
		allZero := true
		for i := 1; i < 31; i++ {
			if b[i] != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return true
		}
	}
	return false
}

type sigItem struct {
	msg []byte
	pub []byte
	sig []byte
}

func verifySingleConsensus(it sigItem) (bool, string) {
	if isSmallOrderOrNonCanonicalPub(it.pub) {
		return false, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
	}
	if isNonCanonicalPointBytes(it.sig[0:32]) {
		return false, "ED25519_SIG_INVALID"
	}
	if _, err := new(edwards25519.Point).SetBytes(it.pub); err != nil {
		return false, "ED25519_SIG_INVALID"
	}
	if !ed25519consensus.Verify(ed25519.PublicKey(it.pub), it.msg, it.sig) {
		return false, "ED25519_SIG_INVALID"
	}
	return true, "OK"
}

func verifySliceBatch(items []sigItem, lo, hi int) (bool, int, string) {
	m := hi - lo
	if m <= 4 {
		for i := lo; i < hi; i++ {
			if ok, e := verifySingleConsensus(items[i]); !ok {
				return false, i, e
			}
		}
		return true, -1, "OK"
	}
	v := ed25519consensus.NewPreallocatedBatchVerifier(m)
	checkedPub := make(map[[32]byte]struct{}, 64)
	for i := lo; i < hi; i++ {
		it := items[i]
		var pk [32]byte
		copy(pk[:], it.pub)
		if _, seen := checkedPub[pk]; !seen {
			if isSmallOrderOrNonCanonicalPub(it.pub) {
				return false, i, "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
			}
			checkedPub[pk] = struct{}{}
		}
		if isNonCanonicalPointBytes(it.sig[0:32]) {
			return false, i, "ED25519_SIG_INVALID"
		}
		v.Add(ed25519.PublicKey(it.pub), it.msg, it.sig)
	}
	if v.Verify() {
		return true, -1, "OK"
	}
	return false, -1, "ED25519_SIG_INVALID"
}

func findFirstInvalidSig(items []sigItem, lo, hi int) (int, string) {
	ok, directIdx, directErr := verifySliceBatch(items, lo, hi)
	if ok {
		return -1, "OK"
	}
	if hi-lo <= 4 {
		if directIdx >= 0 {
			return directIdx, directErr
		}
		return lo, directErr
	}
	mid := lo + (hi-lo)/2
	if lf, le := findFirstInvalidSig(items, lo, mid); lf >= 0 {
		return lf, le
	}
	if rf, re := findFirstInvalidSig(items, mid, hi); rf >= 0 {
		return rf, re
	}
	for i := lo; i < hi; i++ {
		if ok1, e1 := verifySingleConsensus(items[i]); !ok1 {
			return i, e1
		}
	}
	return lo, "BATCH_VERIFICATION_INCONSISTENCY_FAIL_CLOSED"
}

type rfc6962Frontier struct {
	stack [32][32]byte
	count uint32
}

func (f *rfc6962Frontier) push(leaf [32]byte) {
	cur := leaf
	idx := f.count
	lvl := 0
	var buf [65]byte
	buf[0] = 0x01
	for (idx & 1) == 1 {
		copy(buf[1:33], f.stack[lvl][:])
		copy(buf[33:65], cur[:])
		cur = sha256.Sum256(buf[:])
		idx >>= 1
		lvl++
	}
	f.stack[lvl] = cur
	f.count++
}

func (f *rfc6962Frontier) finalize() [32]byte {
	if f.count == 0 {
		return sha256.Sum256(nil)
	}
	idx := f.count
	lvl := 0
	hasAcc := false
	var acc [32]byte
	var buf [65]byte
	buf[0] = 0x01
	for idx > 0 {
		if (idx & 1) == 1 {
			if !hasAcc {
				acc = f.stack[lvl]
				hasAcc = true
			} else {
				copy(buf[1:33], f.stack[lvl][:])
				copy(buf[33:65], acc[:])
				acc = sha256.Sum256(buf[:])
			}
		}
		idx >>= 1
		lvl++
	}
	return acc
}

type Result struct {
	Valid          bool    `json:"valid"`
	ErrorCode      string  `json:"error_code"`
	FailIndex      int     `json:"fail_index"`
	MerkleRootHex  string  `json:"merkle_root_hex"`
	RecordsChecked int     `json:"records_checked"`
	CPUMs          float64 `json:"cpu_ms"`
	WallMs         float64 `json:"wall_ms"`
	Engine         string  `json:"engine"`
}

func getCPUMs() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	u := float64(ru.Utime.Sec)*1000.0 + float64(ru.Utime.Usec)/1000.0
	s := float64(ru.Stime.Sec)*1000.0 + float64(ru.Stime.Usec)/1000.0
	return u + s
}

func verifyBlock(data []byte) Result {
	res := Result{Valid: false, FailIndex: -1, Engine: "upstream-ed25519consensus-v0.2.0-" + runtime.Version()}
	if len(data) < 48 || string(data[0:8]) != "TBLK1\x00\x00\x00" {
		res.ErrorCode = "INVALID_HEADER"
		return res
	}
	numRec := int(binary.LittleEndian.Uint32(data[8:12]))
	maxSkew := int64(binary.LittleEndian.Uint32(data[12:16]))
	expectedRoot := data[16:48]
	if numRec <= 0 || numRec > 65536 {
		res.ErrorCode = "INVALID_RECORD_COUNT"
		return res
	}

	sigs := make([]sigItem, numRec)
	var merkle rfc6962Frontier
	var prevHash [32]byte
	var prevTS int64
	off := 48
	var leafBuf [129]byte
	leafBuf[0] = 0x00

	for i := 0; i < numRec; i++ {
		if off+180 > len(data) {
			res.ErrorCode = "TRUNCATED_RECORD"
			res.FailIndex = i
			return res
		}
		recStart := off
		seq := binary.LittleEndian.Uint64(data[off : off+8])
		ts := int64(binary.LittleEndian.Uint64(data[off+8 : off+16]))
		recPrev := data[off+16 : off+48]
		recHash := data[off+48 : off+80]
		pub := data[off+80 : off+112]
		sig := data[off+112 : off+176]
		plen := int(binary.LittleEndian.Uint32(data[off+176 : off+180]))
		off += 180
		if plen > 4096 || off+plen > len(data) {
			res.ErrorCode = "TRUNCATED_PAYLOAD"
			res.FailIndex = i
			return res
		}
		payload := data[off : off+plen]
		off += plen

		if seq != uint64(i) {
			res.ErrorCode = "SEQ_MONOTONIC_VIOLATION"
			res.FailIndex = i
			return res
		}
		if !bytes.Equal(recPrev, prevHash[:]) {
			res.ErrorCode = "CHAIN_FORK_MISMATCH"
			res.FailIndex = i
			return res
		}
		if i > 0 && prevTS >= math.MinInt64+maxSkew && ts < prevTS-maxSkew {
			res.ErrorCode = "TIMESTAMP_ROLLBACK"
			res.FailIndex = i
			return res
		}
		calc := sha256.Sum256(payload)
		if !bytes.Equal(calc[:], recHash) {
			res.ErrorCode = "PAYLOAD_HASH_MISMATCH"
			res.FailIndex = i
			return res
		}
		copy(prevHash[:], recHash)
		prevTS = ts

		copy(leafBuf[1:33], recHash)
		copy(leafBuf[33:65], pub)
		copy(leafBuf[65:129], sig)
		merkle.push(sha256.Sum256(leafBuf[:]))

		sigs[i] = sigItem{msg: data[recStart : recStart+80], pub: pub, sig: sig}
	}
	if off != len(data) {
		res.ErrorCode = "TRAILING_BYTES"
		return res
	}
	root := merkle.finalize()
	res.MerkleRootHex = hex.EncodeToString(root[:])
	if !bytes.Equal(root[:], expectedRoot) {
		res.ErrorCode = "MERKLE_ROOT_MISMATCH"
		return res
	}

	if fi, feCode := findFirstInvalidSig(sigs, 0, numRec); fi >= 0 {
		res.ErrorCode = feCode
		res.FailIndex = fi
		return res
	}
	res.Valid = true
	res.ErrorCode = "OK"
	res.RecordsChecked = numRec
	return res
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: baseline_go_batch <block.tblk> [iters]")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	iters := 1
	if len(os.Args) >= 3 {
		fmt.Sscanf(os.Args[2], "%d", &iters)
		if iters < 1 {
			iters = 1
		}
	}
	t0 := time.Now()
	c0 := getCPUMs()
	var last Result
	for it := 0; it < iters; it++ {
		last = verifyBlock(data)
	}
	c1 := getCPUMs()
	w1 := time.Since(t0)
	last.CPUMs = (c1 - c0) / float64(iters)
	last.WallMs = float64(w1.Nanoseconds()) / 1e6 / float64(iters)
	enc, _ := json.Marshal(last)
	fmt.Println(string(enc))
}
