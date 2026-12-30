//go:build windows

package winfsp

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const WinFspDownloadURL = "https://winfsp.dev/rel/"

type DriverStatus struct {
	Installed bool
	DLLPath   string
}

func (d DriverStatus) String() string {
	if d.Installed {
		return "WinFsp: Installed"
	}
	return "WinFsp: Not installed (required to mount)"
}

const (
	hkeyLocalMachine = uintptr(0x80000002)
	rrfRtRegSz       = 0x00000002
)

var procRegGetValueW = advapi32.NewProc("RegGetValueW")

func winfspDLLName() string {
	switch runtime.GOARCH {
	case "arm64":
		return "winfsp-a64.dll"
	case "386":
		return "winfsp-x86.dll"
	default:
		return "winfsp-x64.dll"
	}
}

func readRegString(subKey, valueName string) string {
	subPtr, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return ""
	}
	valPtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return ""
	}
	var buf [512]uint16
	size := uint32(len(buf) * 2)
	r, _, _ := procRegGetValueW.Call(
		hkeyLocalMachine,
		uintptr(unsafe.Pointer(subPtr)),
		uintptr(unsafe.Pointer(valPtr)),
		rrfRtRegSz,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:])
}

// LocateDriver checks for an official WinFsp installation via the Windows Registry
// and standard Program Files directories.
func LocateDriver() DriverStatus {
	dllName := winfspDLLName()
	var candidates []string

	for _, regKey := range []string{`SOFTWARE\WOW6432Node\WinFsp`, `SOFTWARE\WinFsp`} {
		if dir := readRegString(regKey, "InstallDir"); dir != "" {
			candidates = append(candidates, filepath.Join(dir, "bin", dllName))
		}
	}

	if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
		candidates = append(candidates, filepath.Join(pf86, "WinFsp", "bin", dllName))
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		candidates = append(candidates, filepath.Join(pf, "WinFsp", "bin", dllName))
	}

	for _, dll := range candidates {
		if st, err := os.Stat(dll); err == nil && !st.IsDir() {
			return DriverStatus{Installed: true, DLLPath: dll}
		}
	}
	return DriverStatus{Installed: false}
}

// EnsureDriverReady verifies that official WinFsp is installed and returns the path to the arch-matched WinFsp DLL.
func EnsureDriverReady() (string, error) {
	st := LocateDriver()
	if !st.Installed {
		return "", fmt.Errorf("WinFsp is not installed (looking for %s).\n\nPlease download and install the official WinFsp driver from:\n%s\n\nThen try mounting again.", winfspDLLName(), WinFspDownloadURL)
	}
	return st.DLLPath, nil
}
