package sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRealSolidExplorerVault(t *testing.T) {
	encDir := filepath.Join("..", "..", "..", "..", "..", "..", "..", "work", "enc", "test_folder.sec")
	plainDir := filepath.Join("..", "..", "..", "..", "..", "..", "..", "work", "plain", "test_folder")
	if _, err := os.Stat(encDir); err != nil {
		t.Skip("real test_folder.sec not present in environment")
	}

	// Wrong password must fail cleanly.
	if _, err := OpenVault(encDir, "wrong_password", true); err != ErrInvalidPassword {
		t.Fatalf("expected ErrInvalidPassword, got %v", err)
	}

	v, err := OpenVault(encDir, "test_password", true)
	if err != nil {
		t.Fatalf("OpenVault failed: %v", err)
	}
	info := v.Info()
	if info.KDF != KDFCurrentSHA256 || info.VerifierMode != VerifierCurrentHMAC || info.NameMode != NameModeSIV {
		t.Fatalf("unexpected vault info: %+v", info)
	}

	// Root listing must hide .key and show folder 1, folder 2, test_text_file.txt
	rootEntries, err := v.ReadDir("")
	if err != nil {
		t.Fatalf("ReadDir root failed: %v", err)
	}
	if len(rootEntries) != 3 {
		t.Fatalf("expected 3 root entries (excluding .key), got %d: %+v", len(rootEntries), rootEntries)
	}

	// Verify VaultStats counts
	stats, err := v.Stats()
	if err != nil {
		t.Fatalf("Stats failed: %v", err)
	}
	if stats.Files != 3 || stats.Dirs != 2 || stats.TotalBytes != 684 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Extract full tree and compare against work/plain/test_folder when present
	outDir := t.TempDir()
	n, err := v.DecryptToDir(outDir)
	if err != nil {
		t.Fatalf("DecryptToDir failed: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 decrypted files, got %d", n)
	}

	for _, rel := range []string{
		"test_text_file.txt",
		filepath.Join("folder 1", "divar-median-prices.csv"),
		filepath.Join("folder 2", "hdd.txt"),
	} {
		got, err := os.ReadFile(filepath.Join(outDir, rel))
		if err != nil || len(got) == 0 {
			t.Fatalf("read decrypted %s: err=%v len=%d", rel, err, len(got))
		}
		if want, perr := os.ReadFile(filepath.Join(plainDir, rel)); perr == nil {
			if !bytes.Equal(want, got) {
				t.Fatalf("mismatch on %s: want %d bytes, got %d bytes", rel, len(want), len(got))
			}
		}
	}

	// Verify O(1) random-access ReadAt across block boundaries (16-byte AES blocks).
	wantHDD, err := os.ReadFile(filepath.Join(outDir, "folder 2", "hdd.txt"))
	if err != nil || len(wantHDD) != 462 {
		t.Fatalf("unexpected hdd.txt: err=%v len=%d", err, len(wantHDD))
	}
	vf, err := v.OpenFile("folder 2/hdd.txt", false)
	if err != nil {
		t.Fatalf("OpenFile hdd.txt: %v", err)
	}
	defer vf.Close()

	for _, tc := range []struct {
		off int64
		ln  int
	}{
		{0, 10}, {7, 25}, {15, 3}, {16, 32}, {17, 64}, {100, 150}, {int64(len(wantHDD) - 12), 12},
	} {
		buf := make([]byte, tc.ln)
		rn, err := vf.ReadAt(buf, tc.off)
		if err != nil {
			t.Fatalf("ReadAt(%d,%d) err=%v", tc.off, tc.ln, err)
		}
		if rn != tc.ln || !bytes.Equal(buf, wantHDD[tc.off:tc.off+int64(tc.ln)]) {
			t.Fatalf("ReadAt(%d,%d) mismatch", tc.off, tc.ln)
		}
	}
}

func TestRoundTripReadWriteAndSingleFile(t *testing.T) {
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "myvault.sec")
	pw := "MySuperSecret!123"

	v, err := CreateVault(vaultDir, pw)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	// Create nested dir + file
	dirH, err := v.CreateFile("docs", true)
	if err != nil {
		t.Fatalf("CreateFile dir: %v", err)
	}
	dirH.Close()

	fh, err := v.CreateFile("docs/notes.txt", false)
	if err != nil {
		t.Fatalf("CreateFile file: %v", err)
	}
	if _, err := fh.WriteAt([]byte("hello "), 0); err != nil {
		t.Fatalf("WriteAt 0: %v", err)
	}
	if _, err := fh.WriteAt([]byte("world!"), 6); err != nil {
		t.Fatalf("WriteAt 6: %v", err)
	}
	// Sparse gap write
	if _, err := fh.WriteAt([]byte("END"), 32); err != nil {
		t.Fatalf("WriteAt 32: %v", err)
	}
	fh.Close()

	// Re-open vault and verify
	v2, err := OpenVault(vaultDir, pw, false)
	if err != nil {
		t.Fatalf("re-open vault: %v", err)
	}
	fh2, err := v2.OpenFile("docs/notes.txt", true)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	got := make([]byte, 35)
	if _, err := fh2.ReadAt(got, 0); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	want := append(append([]byte("hello world!"), make([]byte, 20)...), []byte("END")...)
	if !bytes.Equal(got, want) {
		t.Fatalf("sparse write mismatch:\ngot:  %x\nwant: %x", got, want)
	}
	// Truncate and rename
	if err := fh2.Truncate(12); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	fh2.Close()
	if err := v2.Rename("docs/notes.txt", "docs/renamed.txt", false); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	st, err := v2.Stat("docs/renamed.txt")
	if err != nil || st.Size != 12 {
		t.Fatalf("Stat after rename/truncate: st=%+v err=%v", st, err)
	}

	// Single-file .sec round-trip
	plainFile := filepath.Join(tmp, "sample.bin")
	secFile := filepath.Join(tmp, "sample.bin.sec")
	decFile := filepath.Join(tmp, "sample.dec.bin")
	payload := bytes.Repeat([]byte("SolidExplorerAES256CTR"), 1000)
	if err := os.WriteFile(plainFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EncryptSingleFile(plainFile, secFile, pw); err != nil {
		t.Fatalf("EncryptSingleFile: %v", err)
	}
	if _, _, err := DecryptSingleFile(secFile, decFile, pw); err != nil {
		t.Fatalf("DecryptSingleFile: %v", err)
	}
	decBytes, _ := os.ReadFile(decFile)
	if !bytes.Equal(decBytes, payload) {
		t.Fatalf("single-file round-trip mismatch")
	}
}

func TestLegacyVaultAutoDetection(t *testing.T) {
	tmp := t.TempDir()
	vaultDir := filepath.Join(tmp, "legacy.sec")
	os.MkdirAll(vaultDir, 0o755)

	pw := "legacy_pass"
	salt, _ := RandomBytes(SaltLength)
	containerIV, _ := RandomBytes(IVLength)
	key := DeriveKey(pw, salt, KDFLegacySHA1)
	blk, _ := aes.NewCipher(key)

	encName := func(s string) string {
		b := make([]byte, len(s))
		cipher.NewCTR(blk, containerIV).XORKeyStream(b, []byte(s))
		return base64.RawURLEncoding.EncodeToString(b)
	}

	// Write legacy .key sentinel (36 bytes, legacy verifier)
	keyHdr, _ := BuildHeader(salt, containerIV, key, VerifierLegacyCTR)
	khb := keyHdr.Bytes()
	os.WriteFile(filepath.Join(vaultDir, encName(".key")), khb[:], 0o644)

	// Write legacy file
	fileIV, _ := RandomBytes(IVLength)
	fileHdr, _ := BuildHeader(salt, fileIV, key, VerifierLegacyCTR)
	fhb := fileHdr.Bytes()
	pt := []byte("legacy content ok!")
	ct := make([]byte, len(pt))
	cipher.NewCTR(blk, fileIV).XORKeyStream(ct, pt)
	os.WriteFile(filepath.Join(vaultDir, encName("old.txt")), append(fhb[:], ct...), 0o644)

	v, err := OpenVault(vaultDir, pw, true)
	if err != nil {
		t.Fatalf("OpenVault legacy failed: %v", err)
	}
	info := v.Info()
	if info.KDF != KDFLegacySHA1 || info.VerifierMode != VerifierLegacyCTR || info.NameMode != NameModeLegacyCTR {
		t.Fatalf("unexpected legacy info: %+v", info)
	}
	entries, err := v.ReadDir("")
	if err != nil || len(entries) != 1 || entries[0].Name != "old.txt" {
		t.Fatalf("legacy ReadDir unexpected: %+v err=%v", entries, err)
	}
	fh, err := v.OpenFile("old.txt", false)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	buf := make([]byte, len(pt))
	if _, err := fh.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, pt) {
		t.Fatalf("legacy content mismatch: got %q", buf)
	}
}
