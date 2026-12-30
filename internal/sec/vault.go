package sec

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const KeyFileName = ".key"

var (
	ErrEmptyVault     = errors.New("encrypted folder contains no valid .sec files")
	ErrReadOnly       = errors.New("vault is mounted read-only")
	ErrNotFound       = os.ErrNotExist
	ErrAlreadyExists  = os.ErrExist
	ErrNotEmpty       = errors.New("directory not empty")
	ErrProtectedEntry = errors.New("cannot modify internal vault key file")
)

// VaultInfo describes the detected cryptographic parameters of an opened .sec folder.
type VaultInfo struct {
	RootDir      string
	KDF          KDFSpec
	VerifierMode VerifierMode
	NameMode     NameMode
	ReadOnly     bool
	KeyFileRaw   string
}

// EntryInfo represents metadata for a decrypted virtual file or directory.
type EntryInfo struct {
	Name    string
	IsDir   bool
	Size    int64
	ModTime time.Time
	Mode    os.FileMode
}

// Vault provides thread-safe, random-access read/write operations over a Solid Explorer .sec folder.
type Vault struct {
	mu           sync.RWMutex
	rootDir      string
	readOnly     bool
	salt         [SaltLength]byte
	containerIV  [IVLength]byte
	key          []byte
	block        cipher.Block
	kdf          KDFSpec
	verifierMode VerifierMode
	names        *NameCodec
	keyFileRaw   string
}

// OpenVault opens an existing Solid Explorer .sec folder, auto-detecting v3.6+ vs legacy format.
func OpenVault(rootDir, password string, readOnly bool) (*Vault, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(absRoot)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", rootDir)
	}

	// 1. Find a candidate file to read the 36-byte header (prefer 36-byte key file at root).
	keyCandPath, keyCandName, rootNames, err := findKeyCandidate(absRoot)
	if err != nil {
		return nil, err
	}

	hdr, err := readFileHeader(keyCandPath)
	if err != nil {
		return nil, err
	}

	// 2. Try current KDF (SHA-256 x 100001), then legacy KDF (SHA-1 x 1024).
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
		return nil, ErrInvalidPassword
	}

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// 3. Detect filename codec: SIV (v3.6+) vs Legacy CTR (using key file's IV).
	sivCodec, err := NewSIVNameCodec(key)
	if err != nil {
		return nil, err
	}
	useSIV := false
	for _, rn := range rootNames {
		if _, derr := sivCodec.Decode(rn); derr == nil {
			useSIV = true
			break
		}
	}

	var codec *NameCodec
	if useSIV {
		codec = sivCodec
	} else {
		codec, err = NewLegacyCTRNameCodec(key, hdr.IV)
		if err != nil {
			return nil, err
		}
	}

	// Locate raw name of the ".key" sentinel if present at root.
	keyRaw := ""
	if encKey, eerr := codec.Encode(KeyFileName); eerr == nil {
		if _, serr := os.Stat(filepath.Join(absRoot, encKey)); serr == nil {
			keyRaw = encKey
		}
	}
	if keyRaw == "" && keyCandName != "" {
		if dec, derr := codec.Decode(keyCandName); derr == nil && dec == KeyFileName {
			keyRaw = keyCandName
		}
	}

	return &Vault{
		rootDir:      absRoot,
		readOnly:     readOnly,
		salt:         hdr.Salt,
		containerIV:  hdr.IV,
		key:          key,
		block:        blk,
		kdf:          usedKDF,
		verifierMode: usedVer,
		names:        codec,
		keyFileRaw:   keyRaw,
	}, nil
}

// CreateVault initializes a new Solid Explorer v3.6+ compatible .sec folder with an encrypted .key file.
func CreateVault(rootDir, password string) (*Vault, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absRoot, 0o755); err != nil {
		return nil, err
	}
	saltBytes, err := RandomBytes(SaltLength)
	if err != nil {
		return nil, err
	}
	ivBytes, err := RandomBytes(IVLength)
	if err != nil {
		return nil, err
	}
	var salt [SaltLength]byte
	var iv [IVLength]byte
	copy(salt[:], saltBytes)
	copy(iv[:], ivBytes)

	key := DeriveKey(password, salt[:], KDFCurrentSHA256)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	codec, err := NewSIVNameCodec(key)
	if err != nil {
		return nil, err
	}

	keyRaw, err := codec.Encode(KeyFileName)
	if err != nil {
		return nil, err
	}
	hdr, err := BuildHeader(salt[:], iv[:], key, VerifierCurrentHMAC)
	if err != nil {
		return nil, err
	}
	hb := hdr.Bytes()
	if err := os.WriteFile(filepath.Join(absRoot, keyRaw), hb[:], 0o644); err != nil {
		return nil, err
	}

	return &Vault{
		rootDir:      absRoot,
		readOnly:     false,
		salt:         salt,
		containerIV:  iv,
		key:          key,
		block:        blk,
		kdf:          KDFCurrentSHA256,
		verifierMode: VerifierCurrentHMAC,
		names:        codec,
		keyFileRaw:   keyRaw,
	}, nil
}

func (v *Vault) Info() VaultInfo {
	return VaultInfo{
		RootDir:      v.rootDir,
		KDF:          v.kdf,
		VerifierMode: v.verifierMode,
		NameMode:     v.names.Mode(),
		ReadOnly:     v.readOnly,
		KeyFileRaw:   v.keyFileRaw,
	}
}

func (v *Vault) ReadOnly() bool { return v.readOnly }

type VaultStats struct {
	Files      int
	Dirs       int
	TotalBytes int64
}

// Stats recursively counts decrypted files, subdirectories, and total plaintext bytes.
func (v *Vault) Stats() (VaultStats, error) {
	var st VaultStats
	var walk func(vpath string) error
	walk = func(vpath string) error {
		entries, err := v.ReadDir(vpath)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.IsDir {
				st.Dirs++
				sub := e.Name
				if vpath != "" {
					sub = vpath + "/" + e.Name
				}
				if err := walk(sub); err != nil {
					return err
				}
			} else {
				st.Files++
				st.TotalBytes += e.Size
			}
		}
		return nil
	}
	if err := walk(""); err != nil {
		return st, err
	}
	return st, nil
}

func findKeyCandidate(rootDir string) (candPath string, candName string, rootNames []string, err error) {
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return "", "", nil, err
	}
	var fallbackPath, fallbackName string
	for _, e := range entries {
		name := e.Name()
		rootNames = append(rootNames, name)
		if e.IsDir() {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		if info.Size() == HeaderLength {
			return filepath.Join(rootDir, name), name, rootNames, nil
		}
		if info.Size() > HeaderLength && fallbackPath == "" {
			fallbackPath = filepath.Join(rootDir, name)
			fallbackName = name
		}
	}
	if fallbackPath != "" {
		return fallbackPath, fallbackName, rootNames, nil
	}
	// Walk subdirectories if root has only directories.
	_ = filepath.WalkDir(rootDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() || candPath != "" {
			return nil
		}
		info, ierr := d.Info()
		if ierr == nil && info.Size() >= HeaderLength {
			candPath = p
			candName = d.Name()
			return io.EOF
		}
		return nil
	})
	if candPath == "" {
		return "", "", rootNames, ErrEmptyVault
	}
	return candPath, candName, rootNames, nil
}

func readFileHeader(path string) (Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return Header{}, err
	}
	defer f.Close()
	var buf [HeaderLength]byte
	if _, err := io.ReadFull(f, buf[:]); err != nil {
		return Header{}, ErrInvalidHeader
	}
	return ParseHeader(buf[:])
}

// cleanVirtualPath normalizes a Windows or Unix virtual path into slash-separated segments.
func splitVirtualPath(vpath string) []string {
	p := strings.ReplaceAll(vpath, "\\", "/")
	p = strings.Trim(p, "/")
	if p == "" || p == "." {
		return nil
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	return out
}

func (v *Vault) isProtected(segs []string) bool {
	return len(segs) == 1 && segs[0] == KeyFileName
}

// resolveRealPath maps a virtual path (e.g. "/folder 1/divar.csv") to its real encrypted path on disk.
func (v *Vault) resolveRealPath(vpath string) (string, []string, error) {
	segs := splitVirtualPath(vpath)
	if v.isProtected(segs) {
		return "", segs, ErrNotFound
	}
	cur := v.rootDir
	for _, seg := range segs {
		enc, err := v.names.Encode(seg)
		if err != nil {
			return "", segs, err
		}
		cur = filepath.Join(cur, enc)
	}
	return cur, segs, nil
}

func (v *Vault) Stat(vpath string) (EntryInfo, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	realPath, segs, err := v.resolveRealPath(vpath)
	if err != nil {
		return EntryInfo{}, err
	}
	st, err := os.Stat(realPath)
	if err != nil {
		return EntryInfo{}, err
	}
	name := ""
	if len(segs) > 0 {
		name = segs[len(segs)-1]
	}
	size := st.Size()
	if !st.IsDir() {
		if size >= HeaderLength {
			size -= HeaderLength
		} else {
			size = 0
		}
	}
	return EntryInfo{
		Name:    name,
		IsDir:   st.IsDir(),
		Size:    size,
		ModTime: st.ModTime(),
		Mode:    st.Mode(),
	}, nil
}

func (v *Vault) ReadDir(vpath string) ([]EntryInfo, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	realPath, segs, err := v.resolveRealPath(vpath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(realPath)
	if err != nil {
		return nil, err
	}
	isRoot := len(segs) == 0
	out := make([]EntryInfo, 0, len(entries))
	for _, e := range entries {
		rawName := e.Name()
		if isRoot && v.keyFileRaw != "" && rawName == v.keyFileRaw {
			continue
		}
		decName, derr := v.names.Decode(rawName)
		if derr != nil {
			continue
		}
		if isRoot && decName == KeyFileName {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		size := info.Size()
		if !info.IsDir() {
			if size >= HeaderLength {
				size -= HeaderLength
			} else {
				size = 0
			}
		}
		out = append(out, EntryInfo{
			Name:    decName,
			IsDir:   info.IsDir(),
			Size:    size,
			ModTime: info.ModTime(),
			Mode:    info.Mode(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// VaultFile represents an open file or directory handle inside the vault.
type VaultFile struct {
	vault    *Vault
	vpath    string
	realPath string
	isDir    bool
	writable bool
	file     *os.File
	hdr      Header
	mu       sync.Mutex
}

func (v *Vault) OpenFile(vpath string, writable bool) (*VaultFile, error) {
	if writable && v.readOnly {
		return nil, ErrReadOnly
	}
	v.mu.RLock()
	realPath, _, err := v.resolveRealPath(vpath)
	v.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(realPath)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return &VaultFile{
			vault:    v,
			vpath:    vpath,
			realPath: realPath,
			isDir:    true,
			writable: writable,
		}, nil
	}

	flags := os.O_RDONLY
	if writable {
		flags = os.O_RDWR
	}
	f, err := os.OpenFile(realPath, flags, 0o644)
	if err != nil {
		return nil, err
	}
	var hbuf [HeaderLength]byte
	if _, err := io.ReadFull(f, hbuf[:]); err != nil {
		f.Close()
		return nil, ErrInvalidHeader
	}
	hdr, _ := ParseHeader(hbuf[:])
	return &VaultFile{
		vault:    v,
		vpath:    vpath,
		realPath: realPath,
		isDir:    false,
		writable: writable,
		file:     f,
		hdr:      hdr,
	}, nil
}

// CreateFile creates a new encrypted file (with a fresh random IV and 36-byte header) or directory.
func (v *Vault) CreateFile(vpath string, isDir bool) (*VaultFile, error) {
	if v.readOnly {
		return nil, ErrReadOnly
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	realPath, segs, err := v.resolveRealPath(vpath)
	if err != nil {
		return nil, err
	}
	if v.isProtected(segs) {
		return nil, ErrProtectedEntry
	}
	if isDir {
		if err := os.Mkdir(realPath, 0o755); err != nil {
			return nil, err
		}
		return &VaultFile{
			vault:    v,
			vpath:    vpath,
			realPath: realPath,
			isDir:    true,
			writable: true,
		}, nil
	}

	f, err := os.OpenFile(realPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	ivBytes, err := RandomBytes(IVLength)
	if err != nil {
		f.Close()
		os.Remove(realPath)
		return nil, err
	}
	hdr, err := BuildHeader(v.salt[:], ivBytes, v.key, v.verifierMode)
	if err != nil {
		f.Close()
		os.Remove(realPath)
		return nil, err
	}
	hb := hdr.Bytes()
	if _, err := f.WriteAt(hb[:], 0); err != nil {
		f.Close()
		os.Remove(realPath)
		return nil, err
	}
	return &VaultFile{
		vault:    v,
		vpath:    vpath,
		realPath: realPath,
		isDir:    false,
		writable: true,
		file:     f,
		hdr:      hdr,
	}, nil
}

func (vf *VaultFile) IsDir() bool { return vf.isDir }
func (vf *VaultFile) VPath() string { return vf.vpath }

func (vf *VaultFile) Close() error {
	vf.mu.Lock()
	defer vf.mu.Unlock()
	if vf.file != nil {
		err := vf.file.Close()
		vf.file = nil
		return err
	}
	return nil
}

func (vf *VaultFile) Stat() (EntryInfo, error) {
	vf.mu.Lock()
	defer vf.mu.Unlock()
	var st os.FileInfo
	var err error
	if vf.file != nil {
		st, err = vf.file.Stat()
	} else {
		st, err = os.Stat(vf.realPath)
	}
	if err != nil {
		return EntryInfo{}, err
	}
	segs := splitVirtualPath(vf.vpath)
	name := ""
	if len(segs) > 0 {
		name = segs[len(segs)-1]
	}
	size := st.Size()
	if !st.IsDir() {
		if size >= HeaderLength {
			size -= HeaderLength
		} else {
			size = 0
		}
	}
	return EntryInfo{
		Name:    name,
		IsDir:   st.IsDir(),
		Size:    size,
		ModTime: st.ModTime(),
		Mode:    st.Mode(),
	}, nil
}

// ReadAt reads and decrypts len(p) bytes starting at virtual plaintext offset `off`.
func (vf *VaultFile) ReadAt(p []byte, off int64) (int, error) {
	vf.mu.Lock()
	defer vf.mu.Unlock()
	if vf.isDir || vf.file == nil {
		return 0, errors.New("not an open file")
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	n, err := vf.file.ReadAt(p, off+HeaderLength)
	if n > 0 {
		XORAt(vf.vault.block, vf.hdr.IV, uint64(off), p[:n], p[:n])
	}
	return n, err
}

// WriteAt encrypts and writes p at virtual plaintext offset `off`.
func (vf *VaultFile) WriteAt(p []byte, off int64) (int, error) {
	if vf.vault.readOnly || !vf.writable {
		return 0, ErrReadOnly
	}
	vf.mu.Lock()
	defer vf.mu.Unlock()
	if vf.isDir || vf.file == nil {
		return 0, errors.New("not an open file")
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	// If writing past current EOF, zero-fill gap with encrypted zeros so CTR stream stays consistent.
	st, err := vf.file.Stat()
	if err != nil {
		return 0, err
	}
	curPlainSize := st.Size() - HeaderLength
	if curPlainSize < 0 {
		curPlainSize = 0
	}
	if off > curPlainSize {
		gap := off - curPlainSize
		if err := vf.writeZerosLocked(curPlainSize, gap); err != nil {
			return 0, err
		}
	}

	enc := make([]byte, len(p))
	XORAt(vf.vault.block, vf.hdr.IV, uint64(off), enc, p)
	return vf.file.WriteAt(enc, off+HeaderLength)
}

func (vf *VaultFile) writeZerosLocked(startOff, count int64) error {
	buf := make([]byte, 32*1024)
	pos := startOff
	rem := count
	for rem > 0 {
		chunk := int64(len(buf))
		if chunk > rem {
			chunk = rem
		}
		clearSlice(buf[:chunk])
		XORAt(vf.vault.block, vf.hdr.IV, uint64(pos), buf[:chunk], buf[:chunk])
		if _, err := vf.file.WriteAt(buf[:chunk], pos+HeaderLength); err != nil {
			return err
		}
		pos += chunk
		rem -= chunk
	}
	return nil
}

func clearSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Truncate resizes the virtual plaintext file to `size` bytes.
func (vf *VaultFile) Truncate(size int64) error {
	if vf.vault.readOnly || !vf.writable {
		return ErrReadOnly
	}
	vf.mu.Lock()
	defer vf.mu.Unlock()
	if vf.isDir || vf.file == nil {
		return errors.New("not an open file")
	}
	if size < 0 {
		size = 0
	}
	st, err := vf.file.Stat()
	if err != nil {
		return err
	}
	curPlainSize := st.Size() - HeaderLength
	if curPlainSize < 0 {
		curPlainSize = 0
	}
	if size > curPlainSize {
		if err := vf.writeZerosLocked(curPlainSize, size-curPlainSize); err != nil {
			return err
		}
		return nil
	}
	return vf.file.Truncate(size + HeaderLength)
}

// Overwrite resets the file with a fresh random IV and zero length.
func (vf *VaultFile) Overwrite() error {
	if vf.vault.readOnly || !vf.writable {
		return ErrReadOnly
	}
	vf.mu.Lock()
	defer vf.mu.Unlock()
	if vf.isDir || vf.file == nil {
		return errors.New("not an open file")
	}
	ivBytes, err := RandomBytes(IVLength)
	if err != nil {
		return err
	}
	hdr, err := BuildHeader(vf.vault.salt[:], ivBytes, vf.vault.key, vf.vault.verifierMode)
	if err != nil {
		return err
	}
	hb := hdr.Bytes()
	if err := vf.file.Truncate(HeaderLength); err != nil {
		return err
	}
	if _, err := vf.file.WriteAt(hb[:], 0); err != nil {
		return err
	}
	vf.hdr = hdr
	return nil
}

func (vf *VaultFile) Sync() error {
	vf.mu.Lock()
	defer vf.mu.Unlock()
	if vf.file != nil {
		return vf.file.Sync()
	}
	return nil
}

func (v *Vault) Remove(vpath string) error {
	if v.readOnly {
		return ErrReadOnly
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	realPath, segs, err := v.resolveRealPath(vpath)
	if err != nil {
		return err
	}
	if len(segs) == 0 || v.isProtected(segs) {
		return ErrProtectedEntry
	}
	return os.Remove(realPath)
}

func (v *Vault) Rename(oldVPath, newVPath string, replaceIfExists bool) error {
	if v.readOnly {
		return ErrReadOnly
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	oldReal, oldSegs, err := v.resolveRealPath(oldVPath)
	if err != nil {
		return err
	}
	newReal, newSegs, err := v.resolveRealPath(newVPath)
	if err != nil {
		return err
	}
	if len(oldSegs) == 0 || len(newSegs) == 0 || v.isProtected(oldSegs) || v.isProtected(newSegs) {
		return ErrProtectedEntry
	}
	if !replaceIfExists {
		if _, err := os.Stat(newReal); err == nil {
			return ErrAlreadyExists
		}
	} else {
		_ = os.Remove(newReal)
	}
	return os.Rename(oldReal, newReal)
}

func (v *Vault) SetTimes(vpath string, atime, mtime time.Time) error {
	if v.readOnly {
		return ErrReadOnly
	}
	v.mu.RLock()
	realPath, _, err := v.resolveRealPath(vpath)
	v.mu.RUnlock()
	if err != nil {
		return err
	}
	return os.Chtimes(realPath, atime, mtime)
}

// DecryptToDir extracts the entire vault to a destination plaintext directory.
func (v *Vault) DecryptToDir(dstDir string) (int, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return 0, err
	}
	count := 0
	var walk func(vdir, outDir string) error
	walk = func(vdir, outDir string) error {
		entries, err := v.ReadDir(vdir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			childVPath := e.Name
			if vdir != "" {
				childVPath = vdir + "/" + e.Name
			}
			childOut := filepath.Join(outDir, e.Name)
			if e.IsDir {
				if err := os.MkdirAll(childOut, 0o755); err != nil {
					return err
				}
				if err := walk(childVPath, childOut); err != nil {
					return err
				}
				continue
			}
			vf, err := v.OpenFile(childVPath, false)
			if err != nil {
				return err
			}
			out, err := os.Create(childOut)
			if err != nil {
				vf.Close()
				return err
			}
			buf := make([]byte, 64*1024)
			var off int64
			for {
				n, rerr := vf.ReadAt(buf, off)
				if n > 0 {
					if _, werr := out.Write(buf[:n]); werr != nil {
						out.Close()
						vf.Close()
						return werr
					}
					off += int64(n)
				}
				if rerr == io.EOF {
					break
				}
				if rerr != nil {
					out.Close()
					vf.Close()
					return rerr
				}
			}
			out.Close()
			vf.Close()
			_ = os.Chtimes(childOut, e.ModTime, e.ModTime)
			count++
		}
		return nil
	}
	if err := walk("", dstDir); err != nil {
		return count, err
	}
	return count, nil
}

// EncryptFromDir encrypts a plaintext directory into a new Solid Explorer v3.6+ .sec folder.
func EncryptFromDir(srcDir, dstSecDir, password string) (int, error) {
	v, err := CreateVault(dstSecDir, password)
	if err != nil {
		return 0, err
	}
	count := 0
	err = filepath.WalkDir(srcDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		vpath := filepath.ToSlash(rel)
		if d.IsDir() {
			vf, err := v.CreateFile(vpath, true)
			if err != nil {
				return err
			}
			return vf.Close()
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()

		vf, err := v.CreateFile(vpath, false)
		if err != nil {
			return err
		}
		defer vf.Close()

		buf := make([]byte, 64*1024)
		var off int64
		for {
			n, rerr := in.Read(buf)
			if n > 0 {
				if _, werr := vf.WriteAt(buf[:n], off); werr != nil {
					return werr
				}
				off += int64(n)
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return rerr
			}
		}
		count++
		return nil
	})
	return count, err
}
