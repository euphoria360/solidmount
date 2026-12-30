package sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

const cmacBlockSize = 16

var errSIVAuthFailed = errors.New("aes-siv authentication failed")

// aesCMAC implements RFC 4493 AES-CMAC for a 16/24/32-byte AES key.
type aesCMAC struct {
	block cipher.Block
	k1    [cmacBlockSize]byte
	k2    [cmacBlockSize]byte
}

func newAESCMAC(key []byte) (*aesCMAC, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	c := &aesCMAC{block: b}
	var l [cmacBlockSize]byte
	b.Encrypt(l[:], l[:])
	dbl(&c.k1, &l)
	dbl(&c.k2, &c.k1)
	return c, nil
}

// dbl performs multiplication by x in GF(2^128) with polynomial x^128 + x^7 + x^2 + x + 1 (0x87).
func dbl(dst, src *[cmacBlockSize]byte) {
	var carry byte
	for i := cmacBlockSize - 1; i >= 0; i-- {
		v := src[i]
		dst[i] = (v << 1) | carry
		carry = v >> 7
	}
	if carry != 0 {
		dst[cmacBlockSize-1] ^= 0x87
	}
}

func (c *aesCMAC) sum(msg []byte) [cmacBlockSize]byte {
	var x, y [cmacBlockSize]byte
	n := len(msg)
	nBlocks := (n + cmacBlockSize - 1) / cmacBlockSize
	if nBlocks == 0 {
		nBlocks = 1
	}
	complete := n > 0 && n%cmacBlockSize == 0

	for i := 0; i < nBlocks-1; i++ {
		off := i * cmacBlockSize
		for j := 0; j < cmacBlockSize; j++ {
			y[j] = x[j] ^ msg[off+j]
		}
		c.block.Encrypt(x[:], y[:])
	}

	var last [cmacBlockSize]byte
	lastOff := (nBlocks - 1) * cmacBlockSize
	rem := msg[lastOff:]
	if complete {
		for j := 0; j < cmacBlockSize; j++ {
			last[j] = rem[j] ^ c.k1[j]
		}
	} else {
		copy(last[:], rem)
		last[len(rem)] = 0x80
		for j := 0; j < cmacBlockSize; j++ {
			last[j] ^= c.k2[j]
		}
	}
	for j := 0; j < cmacBlockSize; j++ {
		y[j] = x[j] ^ last[j]
	}
	c.block.Encrypt(x[:], y[:])
	return x
}

// aesSIV implements RFC 5297 AES-256-SIV (64-byte key: 32-byte CMAC key + 32-byte CTR key),
// matching Tink's com.google.crypto.tink.subtle.AesSiv.
type aesSIV struct {
	cmac   *aesCMAC
	ctrBlk cipher.Block
}

func newAESSIV(key []byte) (*aesSIV, error) {
	if len(key) != 64 {
		return nil, errors.New("aes-256-siv requires a 64-byte key")
	}
	cm, err := newAESCMAC(key[:32])
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[32:])
	if err != nil {
		return nil, err
	}
	return &aesSIV{cmac: cm, ctrBlk: blk}, nil
}

// s2v computes the S2V function (RFC 5297 Section 2.4) for associated data slices + plaintext.
func (s *aesSIV) s2v(ad [][]byte, pt []byte) [cmacBlockSize]byte {
	var zero [cmacBlockSize]byte
	d := s.cmac.sum(zero[:])

	for _, a := range ad {
		var doubled [cmacBlockSize]byte
		dbl(&doubled, &d)
		am := s.cmac.sum(a)
		for i := 0; i < cmacBlockSize; i++ {
			d[i] = doubled[i] ^ am[i]
		}
	}

	var t []byte
	if len(pt) >= cmacBlockSize {
		t = make([]byte, len(pt))
		copy(t, pt)
		off := len(t) - cmacBlockSize
		for i := 0; i < cmacBlockSize; i++ {
			t[off+i] ^= d[i]
		}
	} else {
		var doubled [cmacBlockSize]byte
		dbl(&doubled, &d)
		var padded [cmacBlockSize]byte
		copy(padded[:], pt)
		padded[len(pt)] = 0x80
		t = make([]byte, cmacBlockSize)
		for i := 0; i < cmacBlockSize; i++ {
			t[i] = doubled[i] ^ padded[i]
		}
	}
	return s.cmac.sum(t)
}

func sivCounterIV(v [cmacBlockSize]byte) [cmacBlockSize]byte {
	q := v
	q[8] &= 0x7f
	q[12] &= 0x7f
	return q
}

// EncryptDeterministically returns V (16 bytes) || CTR(pt).
func (s *aesSIV) EncryptDeterministically(pt []byte, ad ...[]byte) []byte {
	v := s.s2v(ad, pt)
	q := sivCounterIV(v)
	out := make([]byte, cmacBlockSize+len(pt))
	copy(out[:cmacBlockSize], v[:])
	stream := cipher.NewCTR(s.ctrBlk, q[:])
	stream.XORKeyStream(out[cmacBlockSize:], pt)
	return out
}

// DecryptDeterministically verifies V and returns plaintext.
func (s *aesSIV) DecryptDeterministically(ct []byte, ad ...[]byte) ([]byte, error) {
	if len(ct) < cmacBlockSize {
		return nil, errSIVAuthFailed
	}
	var v [cmacBlockSize]byte
	copy(v[:], ct[:cmacBlockSize])
	q := sivCounterIV(v)
	pt := make([]byte, len(ct)-cmacBlockSize)
	stream := cipher.NewCTR(s.ctrBlk, q[:])
	stream.XORKeyStream(pt, ct[cmacBlockSize:])

	expected := s.s2v(ad, pt)
	if subtle.ConstantTimeCompare(v[:], expected[:]) != 1 {
		return nil, errSIVAuthFailed
	}
	return pt, nil
}
