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
)

// Exact 8 canonical small-order torsion points on Edwards25519 (verified mathematically).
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
	// Check non-canonical y >= 2^255 - 19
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
	// Check non-canonical -0 (y=1 with sign=1 -> 0x01,0,...,0x80)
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

func largestPow2LessThan(n int) int {
	k := 1
	for (k << 1) < n {
		k <<= 1
	}
	return k
}

func rfc6962Root(leaves [][32]byte) [32]byte {
	n := len(leaves)
	if n == 0 {
		return sha256.Sum256(nil)
	}
	if n == 1 {
		return leaves[0]
	}
	k := largestPow2LessThan(n)
	left := rfc6962Root(leaves[:k])
	right := rfc6962Root(leaves[k:])
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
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
	res := Result{
		Valid:     false,
		FailIndex: -1,
		Engine:    "go-stdlib-" + runtime.Version(),
	}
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

	leaves := make([][32]byte, numRec)
	var prevHash [32]byte
	var prevTS int64
	off := 48
	var leafBuf [129]byte
	leafBuf[0] = 0x00

	// Phase 1: Parse, payload SHA-256, monotonic chain/seq/timestamp, RFC 6962 leaves
	type sigItem struct {
		msg []byte
		pub []byte
		sig []byte
	}
	sigs := make([]sigItem, numRec)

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
		leaves[i] = sha256.Sum256(leafBuf[:])

		sigs[i] = sigItem{
			msg: data[recStart : recStart+80],
			pub: pub,
			sig: sig,
		}
	}

	if off != len(data) {
		res.ErrorCode = "TRAILING_BYTES"
		return res
	}

	root := rfc6962Root(leaves)
	res.MerkleRootHex = hex.EncodeToString(root[:])
	if !bytes.Equal(root[:], expectedRoot) {
		res.ErrorCode = "MERKLE_ROOT_MISMATCH"
		return res
	}

	// Phase 2: Strict RFC 8032 Ed25519 verification
	for i := 0; i < numRec; i++ {
		if isSmallOrderOrNonCanonicalPub(sigs[i].pub) {
			res.ErrorCode = "SMALL_ORDER_OR_NONCANONICAL_PUBKEY"
			res.FailIndex = i
			return res
		}
		if !ed25519.Verify(ed25519.PublicKey(sigs[i].pub), sigs[i].msg, sigs[i].sig) {
			res.ErrorCode = "ED25519_SIG_INVALID"
			res.FailIndex = i
			return res
		}
	}

	res.Valid = true
	res.ErrorCode = "OK"
	res.RecordsChecked = numRec
	return res
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: baseline_go <block.tblk> [iters]")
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
