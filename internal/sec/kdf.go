package sec

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// pbkdf2Key implements RFC 2898 PBKDF2 using the provided hash constructor.
func pbkdf2Key(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	prf := hmac.New(h, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// hkdfSHA256 implements RFC 5869 HKDF with HMAC-SHA256 (matching Tink Hkdf.computeHkdf).
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	// Extract
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	// Expand
	out := make([]byte, 0, length)
	var prev []byte
	var ctr byte = 1
	for len(out) < length {
		exp := hmac.New(sha256.New, prk)
		exp.Write(prev)
		exp.Write(info)
		exp.Write([]byte{ctr})
		prev = exp.Sum(nil)
		out = append(out, prev...)
		ctr++
	}
	return out[:length]
}

// DeriveKey derives a 32-byte AES-256 key from password and salt using the given KDFSpec.
func DeriveKey(password string, salt []byte, spec KDFSpec) []byte {
	pw := []byte(password)
	switch spec {
	case KDFLegacySHA1:
		return pbkdf2Key(pw, salt, 1024, 32, sha1.New)
	default:
		return pbkdf2Key(pw, salt, 100001, 32, sha256.New)
	}
}
