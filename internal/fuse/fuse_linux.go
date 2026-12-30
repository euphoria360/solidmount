//go:build linux

package fuse

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"solidmount/internal/sec"
)

// Linux FUSE v7 opcodes (from <linux/fuse.h>)
const (
	opLookup      = 1
	opForget      = 2
	opGetAttr     = 3
	opSetAttr     = 4
	opMkdir       = 9
	opUnlink      = 10
	opRmdir       = 11
	opRename      = 12
	opOpen        = 14
	opRead        = 15
	opWrite       = 16
	opStatfs      = 17
	opRelease     = 18
	opFsync       = 20
	opFlush       = 25
	opInit        = 26
	opOpendir     = 27
	opReaddir     = 28
	opReleasedir  = 29
	opFsyncdir    = 30
	opAccess      = 34
	opCreate      = 35
	opDestroy     = 38
	opBatchForget = 42
	opRename2     = 45

	fuseAttrSize  = 1 << 3
	fuseAttrAtime = 1 << 4
	fuseAttrMtime = 1 << 5

	dtDir = 4
	dtReg = 8

	maxWriteSize = 128 * 1024
)

type MountSession struct {
	vault      *sec.Vault
	mountPoint string
	fd         int
	uid        uint32
	gid        uint32
	usedHelper string // "fusermount3", "fusermount", or "" (direct mount)

	mu        sync.Mutex
	nextIno   uint64
	inoToPath map[uint64]string
	pathToIno map[string]uint64

	nextFH  uint64
	handles map[uint64]*openFile

	stopped int32
	done    chan struct{}
}

type openFile struct {
	vf      *sec.VaultFile
	vpath   string
	isDir   bool
	entries []sec.EntryInfo
}

// Mount mounts an opened sec.Vault onto a Linux directory via /dev/fuse (CGO-free, musl & glibc compatible).
func Mount(v *sec.Vault, mountPoint string) (*MountSession, error) {
	absMP, err := filepath.Abs(mountPoint)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(absMP)
	if err != nil {
		return nil, fmt.Errorf("mount point %s: %w", absMP, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("mount point %s is not a directory", absMP)
	}

	fd, helper, err := openAndMountFuse(absMP, v.ReadOnly())
	if err != nil {
		return nil, err
	}

	s := &MountSession{
		vault:      v,
		mountPoint: absMP,
		fd:         fd,
		uid:        uint32(os.Getuid()),
		gid:        uint32(os.Getgid()),
		usedHelper: helper,
		nextIno:    2,
		inoToPath:  map[uint64]string{1: ""},
		pathToIno:  map[string]uint64{"": 1},
		nextFH:     1,
		handles:    make(map[uint64]*openFile),
		done:       make(chan struct{}),
	}

	go s.serveLoop()
	return s, nil
}

func (s *MountSession) MountPoint() string { return s.mountPoint }

// Unmount cleanly detaches the FUSE mount and closes all open vault handles.
func (s *MountSession) Unmount() error {
	if !atomic.CompareAndSwapInt32(&s.stopped, 0, 1) {
		return nil
	}

	var umountErr error
	if s.usedHelper != "" {
		cmd := exec.Command(s.usedHelper, "-u", s.mountPoint)
		if out, err := cmd.CombinedOutput(); err != nil {
			// Fallback to lazy unmount if busy
			cmd2 := exec.Command(s.usedHelper, "-uz", s.mountPoint)
			if err2 := cmd2.Run(); err2 != nil {
				umountErr = fmt.Errorf("%s -u failed: %v (%s)", s.usedHelper, err, strings.TrimSpace(string(out)))
			}
		}
	} else {
		if err := syscall.Unmount(s.mountPoint, 0); err != nil {
			_ = syscall.Unmount(s.mountPoint, syscall.MNT_DETACH)
		}
	}

	_ = syscall.Close(s.fd)

	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}

	s.mu.Lock()
	for id, h := range s.handles {
		if h.vf != nil {
			_ = h.vf.Close()
		}
		delete(s.handles, id)
	}
	s.mu.Unlock()
	return umountErr
}

// openAndMountFuse tries fusermount3/fusermount first (works for non-root desktop users),
// and falls back to direct /dev/fuse + mount(2) syscall (works as root on OpenWrt/Alpine without fusermount).
func openAndMountFuse(mountPoint string, readOnly bool) (int, string, error) {
	for _, helper := range []string{"fusermount3", "fusermount"} {
		if _, err := exec.LookPath(helper); err != nil {
			continue
		}
		fd, err := mountViaHelper(helper, mountPoint, readOnly)
		if err == nil {
			return fd, helper, nil
		}
	}

	// Direct /dev/fuse + mount(2) fallback (for root on minimal Linux / OpenWrt / Alpine)
	fd, err := syscall.Open("/dev/fuse", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", fmt.Errorf("failed to open /dev/fuse (ensure fuse/kmod-fuse is loaded and fusermount3 is installed): %w", err)
	}
	opts := fmt.Sprintf("fd=%d,rootmode=40000,user_id=%d,group_id=%d", fd, os.Getuid(), os.Getgid())
	var flags uintptr = syscall.MS_NOSUID | syscall.MS_NODEV
	if readOnly {
		flags |= syscall.MS_RDONLY
	}
	if err := syscall.Mount("solidmount", mountPoint, "fuse.solidmount", flags, opts); err != nil {
		_ = syscall.Close(fd)
		return -1, "", fmt.Errorf("mount(2) fuse.solidmount failed (install fuse3/fusermount3 or run as root): %w", err)
	}
	return fd, "", nil
}

func mountViaHelper(helper, mountPoint string, readOnly bool) (int, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	defer syscall.Close(fds[0])

	opts := "fsname=solidmount,subtype=solidsec"
	if readOnly {
		opts += ",ro"
	}

	childFile := os.NewFile(uintptr(fds[1]), "fuse-comm")
	cmd := exec.Command(helper, "-o", opts, "--", mountPoint)
	cmd.ExtraFiles = []*os.File{childFile}
	cmd.Env = append(os.Environ(), "_FUSE_COMMFD=3")

	outBuf := &bytes.Buffer{}
	cmd.Stderr = outBuf
	if err := cmd.Start(); err != nil {
		childFile.Close()
		return -1, err
	}
	childFile.Close()

	// Receive /dev/fuse fd over SCM_RIGHTS
	buf := make([]byte, 32)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := syscall.Recvmsg(fds[0], buf, oob, 0)
	waitErr := cmd.Wait()
	if err != nil {
		return -1, fmt.Errorf("%s recvmsg failed: %v (%s)", helper, err, strings.TrimSpace(outBuf.String()))
	}
	if waitErr != nil {
		return -1, fmt.Errorf("%s failed: %v (%s)", helper, waitErr, strings.TrimSpace(outBuf.String()))
	}

	cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(cmsgs) == 0 {
		return -1, fmt.Errorf("%s did not return /dev/fuse fd", helper)
	}
	gotFds, err := syscall.ParseUnixRights(&cmsgs[0])
	if err != nil || len(gotFds) == 0 {
		return -1, fmt.Errorf("%s invalid SCM_RIGHTS", helper)
	}
	return gotFds[0], nil
}

func (s *MountSession) getOrAllocIno(vpath string) uint64 {
	vpath = strings.Trim(strings.ReplaceAll(vpath, "\\", "/"), "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if ino, ok := s.pathToIno[vpath]; ok {
		return ino
	}
	ino := s.nextIno
	s.nextIno++
	s.pathToIno[vpath] = ino
	s.inoToPath[ino] = vpath
	return ino
}

func (s *MountSession) pathForIno(ino uint64) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.inoToPath[ino]
	return p, ok
}

func (s *MountSession) renamePathIno(oldPath, newPath string) {
	oldPath = strings.Trim(strings.ReplaceAll(oldPath, "\\", "/"), "/")
	newPath = strings.Trim(strings.ReplaceAll(newPath, "\\", "/"), "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if ino, ok := s.pathToIno[oldPath]; ok {
		delete(s.pathToIno, oldPath)
		s.pathToIno[newPath] = ino
		s.inoToPath[ino] = newPath
	}
}

func (s *MountSession) allocFH(h *openFile) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextFH
	s.nextFH++
	s.handles[id] = h
	return id
}

func (s *MountSession) getFH(id uint64) *openFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handles[id]
}

func (s *MountSession) freeFH(id uint64) {
	s.mu.Lock()
	h := s.handles[id]
	delete(s.handles, id)
	s.mu.Unlock()
	if h != nil && h.vf != nil {
		_ = h.vf.Close()
	}
}

func (s *MountSession) serveLoop() {
	defer close(s.done)
	buf := make([]byte, maxWriteSize+4096)
	for {
		n, err := syscall.Read(s.fd, buf)
		if err != nil {
			if err == syscall.EINTR || err == syscall.EAGAIN {
				continue
			}
			// ENODEV means unmounted
			return
		}
		if n < 40 {
			continue
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		s.handleRequest(req)
	}
}

func (s *MountSession) writeReply(unique uint64, errno int32, payload []byte) {
	total := 16 + len(payload)
	out := make([]byte, total)
	binary.LittleEndian.PutUint32(out[0:4], uint32(total))
	binary.LittleEndian.PutUint32(out[4:8], uint32(-errno))
	binary.LittleEndian.PutUint64(out[8:16], unique)
	if len(payload) > 0 {
		copy(out[16:], payload)
	}
	_, _ = syscall.Write(s.fd, out)
}

func (s *MountSession) fillAttr(dst []byte, ino uint64, st sec.EntryInfo) {
	// fuse_attr is 88 bytes
	var mode uint32
	var nlink uint32
	var size uint64
	if st.IsDir {
		if s.vault.ReadOnly() {
			mode = syscall.S_IFDIR | 0o555
		} else {
			mode = syscall.S_IFDIR | 0o755
		}
		nlink = 2
	} else {
		if s.vault.ReadOnly() {
			mode = syscall.S_IFREG | 0o444
		} else {
			mode = syscall.S_IFREG | 0o644
		}
		nlink = 1
		size = uint64(st.Size)
	}
	blocks := (size + 511) / 512
	mt := st.ModTime
	if mt.IsZero() {
		mt = time.Now()
	}
	secVal := uint64(mt.Unix())
	nsecVal := uint32(mt.Nanosecond())

	binary.LittleEndian.PutUint64(dst[0:8], ino)
	binary.LittleEndian.PutUint64(dst[8:16], size)
	binary.LittleEndian.PutUint64(dst[16:24], blocks)
	binary.LittleEndian.PutUint64(dst[24:32], secVal)   // atime
	binary.LittleEndian.PutUint64(dst[32:40], secVal)   // mtime
	binary.LittleEndian.PutUint64(dst[40:48], secVal)   // ctime
	binary.LittleEndian.PutUint32(dst[48:52], nsecVal)  // atimensec
	binary.LittleEndian.PutUint32(dst[52:56], nsecVal)  // mtimensec
	binary.LittleEndian.PutUint32(dst[56:60], nsecVal)  // ctimensec
	binary.LittleEndian.PutUint32(dst[60:64], mode)
	binary.LittleEndian.PutUint32(dst[64:68], nlink)
	binary.LittleEndian.PutUint32(dst[68:72], s.uid)
	binary.LittleEndian.PutUint32(dst[72:76], s.gid)
	binary.LittleEndian.PutUint32(dst[76:80], 0)    // rdev
	binary.LittleEndian.PutUint32(dst[80:84], 4096) // blksize
	binary.LittleEndian.PutUint32(dst[84:88], 0)    // padding
}

func (s *MountSession) makeEntryOut(ino uint64, st sec.EntryInfo) []byte {
	out := make([]byte, 128)
	binary.LittleEndian.PutUint64(out[0:8], ino)
	binary.LittleEndian.PutUint64(out[8:16], 1)  // generation
	binary.LittleEndian.PutUint64(out[16:24], 1) // entry_valid = 1s
	binary.LittleEndian.PutUint64(out[24:32], 1) // attr_valid = 1s
	s.fillAttr(out[40:128], ino, st)
	return out
}

func (s *MountSession) makeAttrOut(ino uint64, st sec.EntryInfo) []byte {
	out := make([]byte, 104)
	binary.LittleEndian.PutUint64(out[0:8], 1) // attr_valid = 1s
	s.fillAttr(out[16:104], ino, st)
	return out
}

func joinVPath(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func (s *MountSession) handleRequest(req []byte) {
	opcode := binary.LittleEndian.Uint32(req[4:8])
	unique := binary.LittleEndian.Uint64(req[8:16])
	nodeid := binary.LittleEndian.Uint64(req[16:24])
	body := req[40:]

	switch opcode {
	case opInit:
		if len(body) < 16 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		minor := binary.LittleEndian.Uint32(body[4:8])
		maxReadahead := binary.LittleEndian.Uint32(body[8:12])
		outLen := 64
		if minor < 23 {
			outLen = 24
		}
		out := make([]byte, outLen)
		binary.LittleEndian.PutUint32(out[0:4], 7) // major
		respMinor := uint32(31)
		if minor < respMinor {
			respMinor = minor
		}
		binary.LittleEndian.PutUint32(out[4:8], respMinor)
		binary.LittleEndian.PutUint32(out[8:12], maxReadahead)
		binary.LittleEndian.PutUint32(out[12:16], 0) // flags
		binary.LittleEndian.PutUint16(out[16:18], 16)
		binary.LittleEndian.PutUint16(out[18:20], 12)
		binary.LittleEndian.PutUint32(out[20:24], maxWriteSize)
		s.writeReply(unique, 0, out)

	case opDestroy:
		s.writeReply(unique, 0, nil)

	case opForget, opBatchForget:
		// No reply expected for FORGET.

	case opLookup:
		parent, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		name := cString(body)
		child := joinVPath(parent, name)
		st, err := s.vault.Stat(child)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		ino := s.getOrAllocIno(child)
		s.writeReply(unique, 0, s.makeEntryOut(ino, st))

	case opGetAttr:
		vpath, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		st, err := s.vault.Stat(vpath)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		s.writeReply(unique, 0, s.makeAttrOut(nodeid, st))

	case opSetAttr:
		if s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		if len(body) < 88 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		vpath, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		valid := binary.LittleEndian.Uint32(body[0:4])
		if (valid & fuseAttrSize) != 0 {
			newSize := int64(binary.LittleEndian.Uint64(body[16:24]))
			vf, err := s.vault.OpenFile(vpath, true)
			if err != nil {
				s.writeReply(unique, mapErrToErrno(err), nil)
				return
			}
			err = vf.Truncate(newSize)
			_ = vf.Close()
			if err != nil {
				s.writeReply(unique, mapErrToErrno(err), nil)
				return
			}
		}
		if (valid & (fuseAttrAtime | fuseAttrMtime)) != 0 {
			at := time.Unix(int64(binary.LittleEndian.Uint64(body[32:40])), int64(binary.LittleEndian.Uint32(body[56:60])))
			mt := time.Unix(int64(binary.LittleEndian.Uint64(body[40:48])), int64(binary.LittleEndian.Uint32(body[60:64])))
			_ = s.vault.SetTimes(vpath, at, mt)
		}
		st, err := s.vault.Stat(vpath)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		s.writeReply(unique, 0, s.makeAttrOut(nodeid, st))

	case opOpendir:
		vpath, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		entries, err := s.vault.ReadDir(vpath)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		full := make([]sec.EntryInfo, 0, len(entries)+2)
		full = append(full, sec.EntryInfo{Name: ".", IsDir: true}, sec.EntryInfo{Name: "..", IsDir: true})
		full = append(full, entries...)
		fh := s.allocFH(&openFile{vpath: vpath, isDir: true, entries: full})
		out := make([]byte, 16)
		binary.LittleEndian.PutUint64(out[0:8], fh)
		s.writeReply(unique, 0, out)

	case opReaddir:
		if len(body) < 20 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		off := binary.LittleEndian.Uint64(body[8:16])
		maxSize := int(binary.LittleEndian.Uint32(body[16:20]))
		h := s.getFH(fh)
		if h == nil || !h.isDir {
			s.writeReply(unique, int32(syscall.EBADF), nil)
			return
		}
		var out bytes.Buffer
		for i := int(off); i < len(h.entries); i++ {
			e := h.entries[i]
			nameBytes := []byte(e.Name)
			recLen := (24 + len(nameBytes) + 7) &^ 7
			if out.Len()+recLen > maxSize {
				break
			}
			var ino uint64 = 1
			if e.Name != "." && e.Name != ".." {
				ino = s.getOrAllocIno(joinVPath(h.vpath, e.Name))
			}
			var dtype uint32 = dtReg
			if e.IsDir {
				dtype = dtDir
			}
			rec := make([]byte, recLen)
			binary.LittleEndian.PutUint64(rec[0:8], ino)
			binary.LittleEndian.PutUint64(rec[8:16], uint64(i+1))
			binary.LittleEndian.PutUint32(rec[16:20], uint32(len(nameBytes)))
			binary.LittleEndian.PutUint32(rec[20:24], dtype)
			copy(rec[24:], nameBytes)
			out.Write(rec)
		}
		s.writeReply(unique, 0, out.Bytes())

	case opReleasedir:
		if len(body) >= 8 {
			s.freeFH(binary.LittleEndian.Uint64(body[0:8]))
		}
		s.writeReply(unique, 0, nil)

	case opOpen:
		vpath, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		flags := uint32(0)
		if len(body) >= 4 {
			flags = binary.LittleEndian.Uint32(body[0:4])
		}
		wantWrite := (flags & (syscall.O_WRONLY | syscall.O_RDWR)) != 0
		if wantWrite && s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		vf, err := s.vault.OpenFile(vpath, wantWrite)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		fh := s.allocFH(&openFile{vf: vf, vpath: vpath})
		out := make([]byte, 16)
		binary.LittleEndian.PutUint64(out[0:8], fh)
		s.writeReply(unique, 0, out)

	case opCreate:
		if s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		if len(body) < 17 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		parent, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		name := cString(body[16:])
		child := joinVPath(parent, name)
		vf, err := s.vault.CreateFile(child, false)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		st, err := vf.Stat()
		if err != nil {
			_ = vf.Close()
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		ino := s.getOrAllocIno(child)
		fh := s.allocFH(&openFile{vf: vf, vpath: child})
		out := make([]byte, 128+16)
		copy(out[0:128], s.makeEntryOut(ino, st))
		binary.LittleEndian.PutUint64(out[128:136], fh)
		s.writeReply(unique, 0, out)

	case opRead:
		if len(body) < 20 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		off := int64(binary.LittleEndian.Uint64(body[8:16]))
		sz := int(binary.LittleEndian.Uint32(body[16:20]))
		h := s.getFH(fh)
		if h == nil || h.vf == nil {
			s.writeReply(unique, int32(syscall.EBADF), nil)
			return
		}
		data := make([]byte, sz)
		n, err := h.vf.ReadAt(data, off)
		if err != nil && err != io.EOF {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		s.writeReply(unique, 0, data[:n])

	case opWrite:
		if s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		if len(body) < 40 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		fh := binary.LittleEndian.Uint64(body[0:8])
		off := int64(binary.LittleEndian.Uint64(body[8:16]))
		sz := int(binary.LittleEndian.Uint32(body[16:20]))
		h := s.getFH(fh)
		if h == nil || h.vf == nil {
			s.writeReply(unique, int32(syscall.EBADF), nil)
			return
		}
		payload := body[40:]
		if sz < len(payload) {
			payload = payload[:sz]
		}
		n, err := h.vf.WriteAt(payload, off)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		out := make([]byte, 8)
		binary.LittleEndian.PutUint32(out[0:4], uint32(n))
		s.writeReply(unique, 0, out)

	case opFlush, opFsync, opFsyncdir:
		if len(body) >= 8 {
			if h := s.getFH(binary.LittleEndian.Uint64(body[0:8])); h != nil && h.vf != nil {
				_ = h.vf.Sync()
			}
		}
		s.writeReply(unique, 0, nil)

	case opRelease:
		if len(body) >= 8 {
			s.freeFH(binary.LittleEndian.Uint64(body[0:8]))
		}
		s.writeReply(unique, 0, nil)

	case opMkdir:
		if s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		if len(body) < 9 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		parent, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		child := joinVPath(parent, cString(body[8:]))
		vf, err := s.vault.CreateFile(child, true)
		if err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		st, _ := vf.Stat()
		_ = vf.Close()
		ino := s.getOrAllocIno(child)
		s.writeReply(unique, 0, s.makeEntryOut(ino, st))

	case opUnlink, opRmdir:
		if s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		parent, ok := s.pathForIno(nodeid)
		if !ok {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		child := joinVPath(parent, cString(body))
		if err := s.vault.Remove(child); err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		s.writeReply(unique, 0, nil)

	case opRename, opRename2:
		if s.vault.ReadOnly() {
			s.writeReply(unique, int32(syscall.EROFS), nil)
			return
		}
		hdrLen := 8
		if opcode == opRename2 {
			hdrLen = 16
		}
		if len(body) <= hdrLen {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		oldParent, ok1 := s.pathForIno(nodeid)
		newDirIno := binary.LittleEndian.Uint64(body[0:8])
		newParent, ok2 := s.pathForIno(newDirIno)
		if !ok1 || !ok2 {
			s.writeReply(unique, int32(syscall.ENOENT), nil)
			return
		}
		names := body[hdrLen:]
		sep := bytes.IndexByte(names, 0)
		if sep < 0 {
			s.writeReply(unique, int32(syscall.EINVAL), nil)
			return
		}
		oldName := string(names[:sep])
		newName := cString(names[sep+1:])
		oldPath := joinVPath(oldParent, oldName)
		newPath := joinVPath(newParent, newName)
		if err := s.vault.Rename(oldPath, newPath, true); err != nil {
			s.writeReply(unique, mapErrToErrno(err), nil)
			return
		}
		s.renamePathIno(oldPath, newPath)
		s.writeReply(unique, 0, nil)

	case opStatfs:
		var st syscall.Statfs_t
		out := make([]byte, 80)
		if err := syscall.Statfs(s.vault.Info().RootDir, &st); err == nil {
			binary.LittleEndian.PutUint64(out[0:8], st.Blocks)
			if !s.vault.ReadOnly() {
				binary.LittleEndian.PutUint64(out[8:16], st.Bfree)
				binary.LittleEndian.PutUint64(out[16:24], st.Bavail)
			}
			binary.LittleEndian.PutUint64(out[24:32], st.Files)
			binary.LittleEndian.PutUint64(out[32:40], st.Ffree)
			binary.LittleEndian.PutUint32(out[40:44], uint32(st.Bsize))
			binary.LittleEndian.PutUint32(out[44:48], 255)
			binary.LittleEndian.PutUint32(out[48:52], uint32(st.Frsize))
		} else {
			binary.LittleEndian.PutUint32(out[40:44], 4096)
			binary.LittleEndian.PutUint32(out[44:48], 255)
			binary.LittleEndian.PutUint32(out[48:52], 4096)
		}
		s.writeReply(unique, 0, out)

	case opAccess:
		s.writeReply(unique, 0, nil)

	default:
		s.writeReply(unique, int32(syscall.ENOSYS), nil)
	}
}

func mapErrToErrno(err error) int32 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, sec.ErrReadOnly):
		return int32(syscall.EROFS)
	case errors.Is(err, sec.ErrNotFound), os.IsNotExist(err):
		return int32(syscall.ENOENT)
	case errors.Is(err, sec.ErrAlreadyExists), os.IsExist(err):
		return int32(syscall.EEXIST)
	case errors.Is(err, sec.ErrNotEmpty):
		return int32(syscall.ENOTEMPTY)
	case errors.Is(err, sec.ErrProtectedEntry), os.IsPermission(err):
		return int32(syscall.EACCES)
	default:
		return int32(syscall.EIO)
	}
}
