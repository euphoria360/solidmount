//go:build windows

package winfsp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"solidmount/internal/sec"
)

// Windows NTSTATUS constants
const (
	statusSuccess              = 0x00000000
	statusNoMoreFiles          = 0x80000006
	statusInvalidParameter     = 0xC000000D
	statusNoSuchFile           = 0xC000000F
	statusInvalidDeviceRequest = 0xC0000010
	statusEndOfFile            = 0xC0000011
	statusAccessDenied         = 0xC0000022
	statusBufferTooSmall       = 0xC0000023
	statusObjectNameInvalid    = 0xC0000033
	statusObjectNameNotFound   = 0xC0000034
	statusObjectNameCollision  = 0xC0000035
	statusObjectPathNotFound   = 0xC000003A
	statusMediaWriteProtected  = 0xC00000A2
	statusFileIsADirectory     = 0xC00000BA
	statusDirectoryNotEmpty    = 0xC0000101
	statusNotADirectory        = 0xC0000103
	statusCannotDelete         = 0xC0000121

	fileAttrReadOnly  = 0x00000001
	fileAttrDirectory = 0x00000010
	fileAttrNormal    = 0x00000080

	fileDirectoryFile    = 0x00000001
	fileNonDirectoryFile = 0x00000040
	fspCleanupDelete  = 0x01

	allocationUnit = 4096
)

// WinFsp C ABI structs (x64)
// FSP_FSCTL_VOLUME_PARAMS: 504 bytes total.
type fspVolumeParams struct {
	Version                  uint16
	SectorSize               uint16
	SectorsPerAllocationUnit uint16
	MaxComponentLength       uint16
	VolumeCreationTime       uint64
	VolumeSerialNumber       uint32
	TransactTimeout          uint32
	IrpTimeout               uint32
	IrpCapacity              uint32
	FileInfoTimeout          uint32
	Flags                    uint32
	Prefix                   [192]uint16
	FileSystemName           [16]uint16
	V1Reserved               [48]byte
}

// FSP_FSCTL_VOLUME_INFO: 88 bytes total.
type fspVolumeInfo struct {
	TotalSize         uint64
	FreeSize          uint64
	VolumeLabelLength uint16
	VolumeLabel       [32]uint16
}

// FSP_FSCTL_FILE_INFO: 72 bytes total.
type fspFileInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
	AllocationSize uint64
	FileSize       uint64
	CreationTime   uint64
	LastAccessTime uint64
	LastWriteTime  uint64
	ChangeTime     uint64
	IndexNumber    uint64
	HardLinks      uint32
	EaSize         uint32
}

// FSP_FSCTL_DIR_INFO header: 104 bytes followed by FileNameBuf []uint16.
type fspDirInfoHeader struct {
	Size     uint16
	Pad0     [6]byte
	FileInfo fspFileInfo
	Padding  [24]byte
}

// FSP_FILE_SYSTEM_INTERFACE: 64 function pointers (8 bytes each on amd64).
type fspFileSystemInterface struct {
	GetVolumeInfo        uintptr
	SetVolumeLabel       uintptr
	GetSecurityByName    uintptr
	Create               uintptr
	Open                 uintptr
	Overwrite            uintptr
	Cleanup              uintptr
	Close                uintptr
	Read                 uintptr
	Write                uintptr
	Flush                uintptr
	GetFileInfo          uintptr
	SetBasicInfo         uintptr
	SetFileSize          uintptr
	CanDelete            uintptr
	Rename               uintptr
	GetSecurity          uintptr
	SetSecurity          uintptr
	ReadDirectory        uintptr
	ResolveReparsePoints uintptr
	GetReparsePoint      uintptr
	SetReparsePoint      uintptr
	DeleteReparsePoint   uintptr
	GetStreamInfo        uintptr
	GetDirInfoByName     uintptr
	Control              uintptr
	SetDelete            uintptr
	CreateEx             uintptr
	OverwriteEx          uintptr
	GetEa                uintptr
	SetEa                uintptr
	Obsolete0            uintptr
	DispatcherStopped    uintptr
	Reserved             [31]uintptr
}

type openHandle struct {
	vf        *sec.VaultFile
	vpath     string
	isDir     bool
	dirCache  []sec.EntryInfo
	dirLoaded bool
}

// MountSession manages an active WinFsp mount of a Solid Explorer .sec vault.
type MountSession struct {
	vault           *sec.Vault
	mountPoint      string
	volumeLabel string

	dll                *syscall.LazyDLL
	fnCreate           *syscall.LazyProc
	fnDelete           *syscall.LazyProc
	fnSetMountPoint    *syscall.LazyProc
	fnStartDispatcher  *syscall.LazyProc
	fnStopDispatcher   *syscall.LazyProc
	fnAddDirInfo       *syscall.LazyProc
	fsHandle           uintptr
	iface              fspFileSystemInterface
	defaultSD          []byte

	mu      sync.Mutex
	nextID  uintptr
	handles map[uintptr]*openHandle
	stopped int32
}

var (
	advapi32                                       = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSecurityDescriptorToSDW       = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	kernel32                                       = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree                                  = kernel32.NewProc("LocalFree")
	procGetDiskFreeSpaceExW                        = kernel32.NewProc("GetDiskFreeSpaceExW")

	activeMu      sync.RWMutex
	activeSession *MountSession
)

// Mount mounts an opened sec.Vault onto a Windows drive letter (e.g., "Z:") via WinFsp.
func Mount(v *sec.Vault, mountPoint string) (*MountSession, error) {
	mountPoint = strings.TrimRight(mountPoint, "\\")
	if len(mountPoint) == 1 {
		mountPoint += ":"
	}

	dllPath, err := EnsureDriverReady()
	if err != nil {
		return nil, err
	}

	dll := syscall.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("failed to load %s: %w", dllPath, err)
	}

	label := strings.TrimSuffix(filepath.Base(v.Info().RootDir), ".sec")
	if label == "" || label == "." {
		label = "SolidVault"
	}
	if len(label) > 31 {
		label = label[:31]
	}

	s := &MountSession{
		vault:             v,
		mountPoint:        mountPoint,
		volumeLabel:       label,
		dll:               dll,
		fnCreate:          dll.NewProc("FspFileSystemCreate"),
		fnDelete:          dll.NewProc("FspFileSystemDelete"),
		fnSetMountPoint:   dll.NewProc("FspFileSystemSetMountPoint"),
		fnStartDispatcher: dll.NewProc("FspFileSystemStartDispatcher"),
		fnStopDispatcher:  dll.NewProc("FspFileSystemStopDispatcher"),
		fnAddDirInfo:      dll.NewProc("FspFileSystemAddDirInfo"),
		handles:           make(map[uintptr]*openHandle),
		defaultSD:         buildDefaultSD(v.ReadOnly()),
	}

	s.initCallbacks()

	var vp fspVolumeParams
	vp.Version = uint16(unsafe.Sizeof(vp))
	vp.SectorSize = allocationUnit
	vp.SectorsPerAllocationUnit = 1
	vp.MaxComponentLength = 255
	vp.VolumeCreationTime = timeToFileTime(time.Now())
	vp.VolumeSerialNumber = 0x53454301 // "SEC\x01"
	vp.FileInfoTimeout = 1000
	// Flags: CasePreservedNames (1) | UnicodeOnDisk (2) | PostCleanupWhenModifiedOnly (10)
	//        | FlushAndPurgeOnCleanup (14) | UmFileContextIsUserContext2 (16)
	// UmFileContextIsUserContext2 is essential so each Open() gets an independent FileContext handle.
	vp.Flags = (1 << 1) | (1 << 2) | (1 << 10) | (1 << 14) | (1 << 16)
	if v.ReadOnly() {
		vp.Flags |= (1 << 9) // ReadOnlyVolume
	}
	copyUTF16(vp.FileSystemName[:], "SolidSec")

	devicePath, _ := syscall.UTF16PtrFromString("WinFsp.Disk")

	activeMu.Lock()
	activeSession = s
	activeMu.Unlock()

	r, _, _ := s.fnCreate.Call(
		uintptr(unsafe.Pointer(devicePath)),
		uintptr(unsafe.Pointer(&vp)),
		uintptr(unsafe.Pointer(&s.iface)),
		uintptr(unsafe.Pointer(&s.fsHandle)),
	)
	if uint32(r) != statusSuccess {
		s.cleanupOnError()
		return nil, fmt.Errorf("FspFileSystemCreate failed (NTSTATUS=0x%08X)", uint32(r))
	}

	mpUTF16, _ := syscall.UTF16PtrFromString(mountPoint)
	r, _, _ = s.fnSetMountPoint.Call(s.fsHandle, uintptr(unsafe.Pointer(mpUTF16)))
	if uint32(r) != statusSuccess {
		s.fnDelete.Call(s.fsHandle)
		s.fsHandle = 0
		s.cleanupOnError()
		return nil, fmt.Errorf("FspFileSystemSetMountPoint(%s) failed (NTSTATUS=0x%08X) — is that drive letter already in use?", mountPoint, uint32(r))
	}

	r, _, _ = s.fnStartDispatcher.Call(s.fsHandle, 0)
	if uint32(r) != statusSuccess {
		s.fnDelete.Call(s.fsHandle)
		s.fsHandle = 0
		s.cleanupOnError()
		return nil, fmt.Errorf("FspFileSystemStartDispatcher failed (NTSTATUS=0x%08X)", uint32(r))
	}

	return s, nil
}

func (s *MountSession) MountPoint() string { return s.mountPoint }

func (s *MountSession) cleanupOnError() {
	activeMu.Lock()
	if activeSession == s {
		activeSession = nil
	}
	activeMu.Unlock()

}

// Unmount cleanly stops the WinFsp dispatcher, closes all open vault handles,
// and stops the temporary portable WinFsp service if we started it.
func (s *MountSession) Unmount() error {
	if !atomic.CompareAndSwapInt32(&s.stopped, 0, 1) {
		return nil
	}
	if s.fsHandle != 0 {
		s.fnStopDispatcher.Call(s.fsHandle)
		s.fnDelete.Call(s.fsHandle)
		s.fsHandle = 0
	}
	s.mu.Lock()
	for id, h := range s.handles {
		if h.vf != nil {
			_ = h.vf.Close()
		}
		delete(s.handles, id)
	}
	s.mu.Unlock()

	activeMu.Lock()
	if activeSession == s {
		activeSession = nil
	}
	activeMu.Unlock()


	return nil
}

func (s *MountSession) allocHandle(h *openHandle) uintptr {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	id := s.nextID
	s.handles[id] = h
	return id
}

func (s *MountSession) getHandle(id uintptr) *openHandle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handles[id]
}

func (s *MountSession) freeHandle(id uintptr) {
	s.mu.Lock()
	h := s.handles[id]
	delete(s.handles, id)
	s.mu.Unlock()
	if h != nil && h.vf != nil {
		_ = h.vf.Close()
	}
}

func getSession() *MountSession {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return activeSession
}

func (s *MountSession) initCallbacks() {
	s.iface = fspFileSystemInterface{
		GetVolumeInfo:     syscall.NewCallback(cbGetVolumeInfo),
		SetVolumeLabel:    syscall.NewCallback(cbSetVolumeLabel),
		GetSecurityByName: syscall.NewCallback(cbGetSecurityByName),
		Create:            syscall.NewCallback(cbCreate),
		Open:              syscall.NewCallback(cbOpen),
		Overwrite:         syscall.NewCallback(cbOverwrite),
		Cleanup:           syscall.NewCallback(cbCleanup),
		Close:             syscall.NewCallback(cbClose),
		Read:              syscall.NewCallback(cbRead),
		Write:             syscall.NewCallback(cbWrite),
		Flush:             syscall.NewCallback(cbFlush),
		GetFileInfo:       syscall.NewCallback(cbGetFileInfo),
		SetBasicInfo:      syscall.NewCallback(cbSetBasicInfo),
		SetFileSize:       syscall.NewCallback(cbSetFileSize),
		CanDelete:         syscall.NewCallback(cbCanDelete),
		Rename:            syscall.NewCallback(cbRename),
		GetSecurity:       syscall.NewCallback(cbGetSecurity),
		SetSecurity:       syscall.NewCallback(cbSetSecurity),
		ReadDirectory:     syscall.NewCallback(cbReadDirectory),
	}
}

// --- WinFsp Callback Implementations ---

func cbGetVolumeInfo(fs, pVolInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	vi := (*fspVolumeInfo)(unsafe.Pointer(pVolInfo))
	var freeAvail, totalBytes, totalFree uint64
	rootPtr, _ := syscall.UTF16PtrFromString(s.vault.Info().RootDir)
	r, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(rootPtr)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r != 0 {
		vi.TotalSize = totalBytes
		if s.vault.ReadOnly() {
			vi.FreeSize = 0
		} else {
			vi.FreeSize = freeAvail
		}
	} else {
		vi.TotalSize = 64 * 1024 * 1024 * 1024
		vi.FreeSize = 32 * 1024 * 1024 * 1024
	}
	n := copyUTF16(vi.VolumeLabel[:], s.volumeLabel)
	vi.VolumeLabelLength = uint16(n * 2)
	return statusSuccess
}

func cbSetVolumeLabel(fs, pLabel, pVolInfo uintptr) uintptr {
	return statusInvalidDeviceRequest
}

func cbGetSecurityByName(fs, pFileName, pFileAttrs, pSD, pSDSize uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	vpath := utf16PtrToString(pFileName)
	st, err := s.vault.Stat(vpath)
	if err != nil {
		return mapErrToNTStatus(err)
	}
	if pFileAttrs != 0 {
		*(*uint32)(unsafe.Pointer(pFileAttrs)) = entryAttributes(st, s.vault.ReadOnly())
	}
	if pSDSize != 0 {
		return copySD(s.defaultSD, pSD, pSDSize)
	}
	return statusSuccess
}

func cbCreate(fs, pFileName, createOptions, grantedAccess, fileAttrs, pSD, allocSize, pFileCtx, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	vpath := utf16PtrToString(pFileName)
	isDir := (uint32(createOptions) & fileDirectoryFile) != 0

	vf, err := s.vault.CreateFile(vpath, isDir)
	if err != nil {
		return mapErrToNTStatus(err)
	}
	st, err := vf.Stat()
	if err != nil {
		vf.Close()
		return mapErrToNTStatus(err)
	}
	id := s.allocHandle(&openHandle{vf: vf, vpath: vpath, isDir: isDir})
	*(*uintptr)(unsafe.Pointer(pFileCtx)) = id
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, s.vault.ReadOnly())
	return statusSuccess
}

func cbOpen(fs, pFileName, createOptions, grantedAccess, pFileCtx, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	vpath := utf16PtrToString(pFileName)
	writable := !s.vault.ReadOnly()
	vf, err := s.vault.OpenFile(vpath, writable)
	if err != nil {
		// Retry read-only if writable open failed on an existing file
		if writable {
			vf, err = s.vault.OpenFile(vpath, false)
		}
		if err != nil {
			return mapErrToNTStatus(err)
		}
	}
	st, err := vf.Stat()
	if err != nil {
		vf.Close()
		return mapErrToNTStatus(err)
	}
	if st.IsDir && (uint32(createOptions)&fileNonDirectoryFile) != 0 {
		vf.Close()
		return statusFileIsADirectory
	}
	if !st.IsDir && (uint32(createOptions)&fileDirectoryFile) != 0 {
		vf.Close()
		return statusNotADirectory
	}
	id := s.allocHandle(&openHandle{vf: vf, vpath: vpath, isDir: st.IsDir})
	*(*uintptr)(unsafe.Pointer(pFileCtx)) = id
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, s.vault.ReadOnly())
	return statusSuccess
}

func cbOverwrite(fs, fileCtx, fileAttrs, replaceAttrs, allocSize, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil {
		return statusInvalidParameter
	}
	if err := h.vf.Overwrite(); err != nil {
		return mapErrToNTStatus(err)
	}
	st, err := h.vf.Stat()
	if err != nil {
		return mapErrToNTStatus(err)
	}
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, s.vault.ReadOnly())
	return statusSuccess
}

func cbCleanup(fs, fileCtx, pFileName, flags uintptr) uintptr {
	s := getSession()
	if s == nil {
		return 0
	}
	h := s.getHandle(fileCtx)
	if h == nil {
		return 0
	}
	if (uint32(flags)&fspCleanupDelete) != 0 && !s.vault.ReadOnly() {
		target := h.vpath
		if pFileName != 0 {
			if name := utf16PtrToString(pFileName); name != "" {
				target = name
			}
		}
		if h.vf != nil {
			_ = h.vf.Close()
		}
		_ = s.vault.Remove(target)
	}
	return 0
}

func cbClose(fs, fileCtx uintptr) uintptr {
	s := getSession()
	if s != nil {
		s.freeHandle(fileCtx)
	}
	return 0
}

func cbRead(fs, fileCtx, bufPtr, offset, length, pBytesTransferred uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil || h.isDir {
		return statusInvalidParameter
	}
	reqLen := uint32(length)
	if reqLen == 0 {
		*(*uint32)(unsafe.Pointer(pBytesTransferred)) = 0
		return statusSuccess
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(bufPtr)), reqLen)
	n, err := h.vf.ReadAt(buf, int64(offset))
	*(*uint32)(unsafe.Pointer(pBytesTransferred)) = uint32(n)
	if err == io.EOF {
		if n == 0 {
			return statusEndOfFile
		}
		return statusSuccess
	}
	if err != nil {
		return mapErrToNTStatus(err)
	}
	return statusSuccess
}

func cbWrite(fs, fileCtx, bufPtr, offset, length, writeToEOF, constrainedIO, pBytesTransferred, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil || h.isDir {
		return statusInvalidParameter
	}

	st, err := h.vf.Stat()
	if err != nil {
		return mapErrToNTStatus(err)
	}
	writeOff := int64(offset)
	if byte(writeToEOF) != 0 {
		writeOff = st.Size
	}
	reqLen := int64(uint32(length))
	if byte(constrainedIO) != 0 {
		if writeOff >= st.Size {
			*(*uint32)(unsafe.Pointer(pBytesTransferred)) = 0
			fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, false)
			return statusSuccess
		}
		if writeOff+reqLen > st.Size {
			reqLen = st.Size - writeOff
		}
	}
	if reqLen > 0 {
		buf := unsafe.Slice((*byte)(unsafe.Pointer(bufPtr)), reqLen)
		n, werr := h.vf.WriteAt(buf, writeOff)
		*(*uint32)(unsafe.Pointer(pBytesTransferred)) = uint32(n)
		if werr != nil {
			return mapErrToNTStatus(werr)
		}
	} else {
		*(*uint32)(unsafe.Pointer(pBytesTransferred)) = 0
	}

	st, err = h.vf.Stat()
	if err != nil {
		return mapErrToNTStatus(err)
	}
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, false)
	return statusSuccess
}

func cbFlush(fs, fileCtx, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if fileCtx == 0 {
		return statusSuccess
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil {
		return statusSuccess
	}
	_ = h.vf.Sync()
	if pFileInfo != 0 {
		if st, err := h.vf.Stat(); err == nil {
			fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, s.vault.ReadOnly())
		}
	}
	return statusSuccess
}

func cbGetFileInfo(fs, fileCtx, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil {
		return statusInvalidParameter
	}
	st, err := h.vf.Stat()
	if err != nil {
		return mapErrToNTStatus(err)
	}
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, s.vault.ReadOnly())
	return statusSuccess
}

func cbSetBasicInfo(fs, fileCtx, fileAttrs, cTime, aTime, wTime, chgTime, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil {
		return statusInvalidParameter
	}
	if wTime != 0 || aTime != 0 {
		mt := time.Now()
		if wTime != 0 {
			mt = fileTimeToTime(uint64(wTime))
		}
		at := mt
		if aTime != 0 {
			at = fileTimeToTime(uint64(aTime))
		}
		_ = s.vault.SetTimes(h.vpath, at, mt)
	}
	st, err := h.vf.Stat()
	if err != nil {
		return mapErrToNTStatus(err)
	}
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, false)
	return statusSuccess
}

func cbSetFileSize(fs, fileCtx, newSize, setAllocSize, pFileInfo uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	h := s.getHandle(fileCtx)
	if h == nil || h.vf == nil || h.isDir {
		return statusInvalidParameter
	}
	if byte(setAllocSize) == 0 {
		if err := h.vf.Truncate(int64(newSize)); err != nil {
			return mapErrToNTStatus(err)
		}
	}
	st, err := h.vf.Stat()
	if err != nil {
		return mapErrToNTStatus(err)
	}
	fillFileInfo((*fspFileInfo)(unsafe.Pointer(pFileInfo)), st, false)
	return statusSuccess
}

func cbCanDelete(fs, fileCtx, pFileName uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	vpath := utf16PtrToString(pFileName)
	st, err := s.vault.Stat(vpath)
	if err != nil {
		return mapErrToNTStatus(err)
	}
	if st.IsDir {
		entries, err := s.vault.ReadDir(vpath)
		if err != nil {
			return mapErrToNTStatus(err)
		}
		if len(entries) > 0 {
			return statusDirectoryNotEmpty
		}
	}
	return statusSuccess
}

func cbRename(fs, fileCtx, pFileName, pNewFileName, replaceIfExists uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	oldPath := utf16PtrToString(pFileName)
	newPath := utf16PtrToString(pNewFileName)
	h := s.getHandle(fileCtx)
	if h != nil && h.vf != nil {
		// Close underlying handle before Windows os.Rename so sharing lock doesn't block rename.
		_ = h.vf.Close()
	}
	if err := s.vault.Rename(oldPath, newPath, byte(replaceIfExists) != 0); err != nil {
		return mapErrToNTStatus(err)
	}
	if h != nil {
		h.vpath = newPath
		if vf, err := s.vault.OpenFile(newPath, !s.vault.ReadOnly()); err == nil {
			h.vf = vf
		}
	}
	return statusSuccess
}

func cbGetSecurity(fs, fileCtx, pSD, pSDSize uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	return copySD(s.defaultSD, pSD, pSDSize)
}

func cbSetSecurity(fs, fileCtx, secInfo, pModDesc uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	if s.vault.ReadOnly() {
		return statusMediaWriteProtected
	}
	return statusSuccess
}

func cbReadDirectory(fs, fileCtx, pPattern, pMarker, bufPtr, length, pBytesTransferred uintptr) uintptr {
	s := getSession()
	if s == nil {
		return statusInvalidDeviceRequest
	}
	h := s.getHandle(fileCtx)
	if h == nil || !h.isDir {
		return statusNotADirectory
	}

	marker := ""
	if pMarker != 0 {
		marker = utf16PtrToString(pMarker)
	}
	if marker == "" || !h.dirLoaded {
		entries, err := s.vault.ReadDir(h.vpath)
		if err != nil {
			return mapErrToNTStatus(err)
		}
		// Prepend "." and ".." for non-root directories.
		full := make([]sec.EntryInfo, 0, len(entries)+2)
		if strings.Trim(strings.ReplaceAll(h.vpath, "\\", "/"), "/") != "" {
			if st, serr := s.vault.Stat(h.vpath); serr == nil {
				dot := st
				dot.Name = "."
				dotdot := st
				dotdot.Name = ".."
				full = append(full, dot, dotdot)
			}
		}
		full = append(full, entries...)
		h.dirCache = full
		h.dirLoaded = true
	}

	startIdx := 0
	if marker != "" {
		found := false
		for i, e := range h.dirCache {
			if strings.EqualFold(e.Name, marker) {
				startIdx = i + 1
				found = true
				break
			}
		}
		if !found {
			startIdx = len(h.dirCache)
		}
	}

	var dirBuf [104 + 512*2]byte
	for i := startIdx; i < len(h.dirCache); i++ {
		e := h.dirCache[i]
		nameU16, _ := syscall.UTF16FromString(e.Name)
		if len(nameU16) > 0 {
			nameU16 = nameU16[:len(nameU16)-1] // strip trailing NUL
		}
		nameBytes := len(nameU16) * 2
		if 104+nameBytes > len(dirBuf) {
			continue
		}
		for k := range dirBuf[:104] {
			dirBuf[k] = 0
		}
		hdr := (*fspDirInfoHeader)(unsafe.Pointer(&dirBuf[0]))
		hdr.Size = uint16(104 + nameBytes)
		fillFileInfo(&hdr.FileInfo, e, s.vault.ReadOnly())
		dstName := unsafe.Slice((*uint16)(unsafe.Pointer(&dirBuf[104])), len(nameU16))
		copy(dstName, nameU16)

		ok, _, _ := s.fnAddDirInfo.Call(
			uintptr(unsafe.Pointer(&dirBuf[0])),
			bufPtr,
			length,
			pBytesTransferred,
		)
		if ok == 0 {
			return statusSuccess
		}
	}

	// Signal end of directory listing with NULL DirInfo
	s.fnAddDirInfo.Call(0, bufPtr, length, pBytesTransferred)
	return statusSuccess
}

// --- Helpers ---

func entryAttributes(st sec.EntryInfo, readOnly bool) uint32 {
	var attr uint32
	if st.IsDir {
		attr = fileAttrDirectory
	} else {
		attr = fileAttrNormal
	}
	if readOnly {
		attr |= fileAttrReadOnly
	}
	return attr
}

func fillFileInfo(fi *fspFileInfo, st sec.EntryInfo, readOnly bool) {
	if fi == nil {
		return
	}
	*fi = fspFileInfo{}
	fi.FileAttributes = entryAttributes(st, readOnly)
	if !st.IsDir {
		fi.FileSize = uint64(st.Size)
		fi.AllocationSize = ((fi.FileSize + allocationUnit - 1) / allocationUnit) * allocationUnit
	}
	ft := timeToFileTime(st.ModTime)
	fi.CreationTime = ft
	fi.LastAccessTime = ft
	fi.LastWriteTime = ft
	fi.ChangeTime = ft
}

func timeToFileTime(t time.Time) uint64 {
	if t.IsZero() {
		t = time.Now()
	}
	ft := syscall.NsecToFiletime(t.UnixNano())
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

func fileTimeToTime(ft uint64) time.Time {
	sft := syscall.Filetime{
		LowDateTime:  uint32(ft & 0xffffffff),
		HighDateTime: uint32(ft >> 32),
	}
	return time.Unix(0, sft.Nanoseconds())
}

func copyUTF16(dst []uint16, s string) int {
	u, _ := syscall.UTF16FromString(s)
	if len(u) > 0 {
		u = u[:len(u)-1]
	}
	n := copy(dst, u)
	if n < len(dst) {
		dst[n] = 0
	}
	return n
}

func utf16PtrToString(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	// Scan up to 4096 UTF-16 code units for NUL terminator.
	var buf []uint16
	for i := 0; i < 4096; i++ {
		ch := *(*uint16)(unsafe.Pointer(ptr + uintptr(i)*2))
		if ch == 0 {
			break
		}
		buf = append(buf, ch)
	}
	return syscall.UTF16ToString(buf)
}

func buildDefaultSD(readOnly bool) []byte {
	// Permissive SDDL for local user access (Owner: Everyone, Full or Read-Execute).
	sddl := "O:WDG:WDD:(A;;FA;;;WD)"
	if readOnly {
		sddl = "O:WDG:WDD:(A;;FRFX;;;WD)"
	}
	sddlPtr, _ := syscall.UTF16PtrFromString(sddl)
	var sdPtr uintptr
	var sdLen uint32
	r, _, _ := procConvertStringSecurityDescriptorToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		1, // SDDL_REVISION_1
		uintptr(unsafe.Pointer(&sdPtr)),
		uintptr(unsafe.Pointer(&sdLen)),
	)
	if r == 0 || sdPtr == 0 || sdLen == 0 {
		return nil
	}
	defer procLocalFree.Call(sdPtr)
	out := make([]byte, sdLen)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(sdPtr)), sdLen))
	return out
}

func copySD(sd []byte, pBuf, pSize uintptr) uintptr {
	if len(sd) == 0 {
		*(*uintptr)(unsafe.Pointer(pSize)) = 0
		return statusSuccess
	}
	need := uintptr(len(sd))
	have := *(*uintptr)(unsafe.Pointer(pSize))
	*(*uintptr)(unsafe.Pointer(pSize)) = need
	if pBuf == 0 || have < need {
		return statusBufferTooSmall
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(pBuf)), need), sd)
	return statusSuccess
}

func mapErrToNTStatus(err error) uintptr {
	switch {
	case err == nil:
		return statusSuccess
	case errors.Is(err, sec.ErrReadOnly):
		return statusMediaWriteProtected
	case errors.Is(err, sec.ErrNotFound), os.IsNotExist(err):
		return statusObjectNameNotFound
	case errors.Is(err, sec.ErrAlreadyExists), os.IsExist(err):
		return statusObjectNameCollision
	case errors.Is(err, sec.ErrNotEmpty):
		return statusDirectoryNotEmpty
	case errors.Is(err, sec.ErrProtectedEntry):
		return statusAccessDenied
	case os.IsPermission(err):
		return statusAccessDenied
	default:
		return statusInvalidParameter
	}
}
