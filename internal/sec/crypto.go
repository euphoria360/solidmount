package sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

const (
	SaltLength     = 16
	IVLength       = 16
	VerifierLength = 4
	HeaderLength   = SaltLength + IVLength + VerifierLength // 36 bytes
)

var (
	checkLabel     = []byte("SE-check")
	sivKeyInfo     = []byte("SE-names-v1")
	legacyVerifier = [4]byte{0x04, 0x0a, 0xfe, 0x37}

	ErrInvalidHeader   = errors.New("invalid or truncated .sec file header")
	ErrInvalidPassword = errors.New("invalid password")
	ErrNameDecode      = errors.New("failed to decode encrypted filename")
)

type KDFSpec int

const (
	KDFCurrentSHA256 KDFSpec = iota // PBKDF2-HMAC-SHA256 x 100001 (Android 8+ / API >= 26)
	KDFLegacySHA1                   // PBKDF2-HMAC-SHA1 x 1024
)

func (k KDFSpec) String() string {
	if k == KDFLegacySHA1 {
		return "PBKDF2-HMAC-SHA1 (1024)"
	}
	return "PBKDF2-HMAC-SHA256 (100001)"
}

type VerifierMode int

const (
	VerifierCurrentHMAC VerifierMode = iota // HMAC-SHA256(key, "SE-check" || iv)[:4]
	VerifierLegacyCTR                       // AES-256-CTR(key, iv, {0x04,0x0a,0xfe,0x37})
)

func (v VerifierMode) String() string {
	if v == VerifierLegacyCTR {
		return "Legacy AES-CTR verifier"
	}
	return "Current HMAC-SHA256 verifier"
}

type NameMode int

const (
	NameModeSIV       NameMode = iota // v3.6+ HKDF("SE-names-v1") + AES-256-SIV
	NameModeLegacyCTR                 // Legacy AES-256-CTR(key, containerIV)
)

func (n NameMode) String() string {
	if n == NameModeLegacyCTR {
		return "Legacy AES-CTR names"
	}
	return "v3.6+ AES-256-SIV names"
}

// Header represents the 36-byte prefix of every Solid Explorer .sec file.
type Header struct {
	Salt     [SaltLength]byte
	IV       [IVLength]byte
	Verifier [VerifierLength]byte
}

func ParseHeader(b []byte) (Header, error) {
	var h Header
	if len(b) < HeaderLength {
		return h, ErrInvalidHeader
	}
	copy(h.Salt[:], b[0:16])
	copy(h.IV[:], b[16:32])
	copy(h.Verifier[:], b[32:36])
	return h, nil
}

func (h Header) Bytes() [HeaderLength]byte {
	var out [HeaderLength]byte
	copy(out[0:16], h.Salt[:])
	copy(out[16:32], h.IV[:])
	copy(out[32:36], h.Verifier[:])
	return out
}

func ComputeCurrentVerifier(key, iv []byte) [VerifierLength]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(checkLabel)
	mac.Write(iv)
	sum := mac.Sum(nil)
	var out [VerifierLength]byte
	copy(out[:], sum[:VerifierLength])
	return out
}

func ComputeLegacyVerifier(key, iv []byte) ([VerifierLength]byte, error) {
	var out [VerifierLength]byte
	blk, err := aes.NewCipher(key)
	if err != nil {
		return out, err
	}
	stream := cipher.NewCTR(blk, iv)
	stream.XORKeyStream(out[:], legacyVerifier[:])
	return out, nil
}

// CheckHeader verifies whether key matches the header's verifier (current HMAC or legacy CTR).
func CheckHeader(key []byte, h Header) (VerifierMode, bool) {
	cur := ComputeCurrentVerifier(key, h.IV[:])
	if subtle.ConstantTimeCompare(cur[:], h.Verifier[:]) == 1 {
		return VerifierCurrentHMAC, true
	}
	leg, err := ComputeLegacyVerifier(key, h.IV[:])
	if err == nil && subtle.ConstantTimeCompare(leg[:], h.Verifier[:]) == 1 {
		return VerifierLegacyCTR, true
	}
	return 0, false
}

// BuildHeader creates a 36-byte header for a given salt, iv, and key using the specified verifier mode.
func BuildHeader(salt, iv, key []byte, mode VerifierMode) (Header, error) {
	var h Header
	copy(h.Salt[:], salt)
	copy(h.IV[:], iv)
	if mode == VerifierLegacyCTR {
		v, err := ComputeLegacyVerifier(key, iv)
		if err != nil {
			return h, err
		}
		h.Verifier = v
	} else {
		h.Verifier = ComputeCurrentVerifier(key, iv)
	}
	return h, nil
}

func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// addCounter128 computes (iv + blockOffset) mod 2^128 in big-endian byte order,
// matching Solid Explorer's BigInteger(1, mIV).add(BigInteger.valueOf(blockOffset)).
func addCounter128(iv [IVLength]byte, blockOffset uint64) [IVLength]byte {
	lo := binary.BigEndian.Uint64(iv[8:16])
	hi := binary.BigEndian.Uint64(iv[0:8])
	newLo := lo + blockOffset
	if newLo < lo {
		hi++
	}
	var out [IVLength]byte
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], newLo)
	return out
}

// XORAt applies AES-256-CTR keystream at an arbitrary plaintext byte offset `offset`.
// Because AES-CTR is symmetric, XORAt works identically for both encryption and decryption.
func XORAt(block cipher.Block, iv [IVLength]byte, offset uint64, dst, src []byte) {
	if len(src) == 0 {
		return
	}
	blockIdx := offset / aes.BlockSize
	intra := int(offset % aes.BlockSize)
	ctrIV := addCounter128(iv, blockIdx)
	stream := cipher.NewCTR(block, ctrIV[:])
	if intra > 0 {
		var discard [aes.BlockSize]byte
		stream.XORKeyStream(discard[:intra], discard[:intra])
	}
	stream.XORKeyStream(dst, src)
}

// NameCodec encodes and decodes individual path segments (filenames / folder names).
type NameCodec struct {
	mode        NameMode
	siv         *aesSIV
	legacyBlock cipher.Block
	legacyIV    [IVLength]byte
}

func NewSIVNameCodec(key []byte) (*NameCodec, error) {
	sivKey := hkdfSHA256(key, nil, sivKeyInfo, 64)
	siv, err := newAESSIV(sivKey)
	if err != nil {
		return nil, err
	}
	return &NameCodec{mode: NameModeSIV, siv: siv}, nil
}

func NewLegacyCTRNameCodec(key []byte, containerIV [IVLength]byte) (*NameCodec, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &NameCodec{mode: NameModeLegacyCTR, legacyBlock: blk, legacyIV: containerIV}, nil
}

func (c *NameCodec) Mode() NameMode { return c.mode }

func (c *NameCodec) Encode(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	var raw []byte
	if c.mode == NameModeSIV {
		raw = c.siv.EncryptDeterministically([]byte(plain), []byte{})
	} else {
		raw = make([]byte, len(plain))
		stream := cipher.NewCTR(c.legacyBlock, c.legacyIV[:])
		stream.XORKeyStream(raw, []byte(plain))
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	if len(enc) > 255 {
		return "", fmt.Errorf("encrypted filename exceeds 255 characters (%d)", len(enc))
	}
	return enc, nil
}

func (c *NameCodec) Decode(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", ErrNameDecode
	}
	var pt []byte
	if c.mode == NameModeSIV {
		pt, err = c.siv.DecryptDeterministically(raw, []byte{})
		if err != nil {
			return "", ErrNameDecode
		}
	} else {
		pt = make([]byte, len(raw))
		stream := cipher.NewCTR(c.legacyBlock, c.legacyIV[:])
		stream.XORKeyStream(pt, raw)
	}
	s := string(pt)
	if !isPlausibleName(s) {
		return "", ErrNameDecode
	}
	return s, nil
}

func isPlausibleName(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

// DecryptSingleFile decrypts a standalone Solid Explorer single .sec file (not inside a .sec folder).
func DecryptSingleFile(srcPath, dstPath, password string) (KDFSpec, VerifierMode, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, err
	}
	defer in.Close()

	var hdrBuf [HeaderLength]byte
	if _, err := io.ReadFull(in, hdrBuf[:]); err != nil {
		return 0, 0, ErrInvalidHeader
	}
	hdr, _ := ParseHeader(hdrBuf[:])

	var key []byte
	var usedKDF KDFSpec
	var usedVer VerifierMode
	matched := false
	for _, spec := range []KDFSpec{KDFCurrentSHA256, KDFLegacySHA1} {
		k := DeriveKey(password, hdr.Salt[:], spec)
		if vm, ok := CheckHeader(k, hdr); ok {
			key = k
			usedKDF = spec
			usedVer = vm
			matched = true
			break
		}
	}
	if !matched {
		return 0, 0, ErrInvalidPassword
	}

	blk, err := aes.NewCipher(key)
	if err != nil {
		return 0, 0, err
	}
	out, err := os.Create(dstPath)
	if err != nil {
		return 0, 0, err
	}
	defer out.Close()

	stream := cipher.NewCTR(blk, hdr.IV[:])
	buf := make([]byte, 64*1024)
	for {
		n, rerr := in.Read(buf)
		if n > 0 {
			stream.XORKeyStream(buf[:n], buf[:n])
			if _, werr := out.Write(buf[:n]); werr != nil {
				return usedKDF, usedVer, werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return usedKDF, usedVer, rerr
		}
	}
	return usedKDF, usedVer, nil
}

// EncryptSingleFile encrypts a standalone file into Solid Explorer v3.6+ single .sec format.
func EncryptSingleFile(srcPath, dstPath, password string) error {
	salt, err := RandomBytes(SaltLength)
	if err != nil {
		return err
	}
	iv, err := RandomBytes(IVLength)
	if err != nil {
		return err
	}
	key := DeriveKey(password, salt, KDFCurrentSHA256)
	hdr, err := BuildHeader(salt, iv, key, VerifierCurrentHMAC)
	if err != nil {
		return err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return err
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	defer out.Close()

	hb := hdr.Bytes()
	if _, err := out.Write(hb[:]); err != nil {
		return err
	}
	stream := cipher.NewCTR(blk, iv)
	buf := make([]byte, 64*1024)
	for {
		n, rerr := in.Read(buf)
		if n > 0 {
			stream.XORKeyStream(buf[:n], buf[:n])
			if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return nil
}
