//go:build !windows

package winfsp

import (
	"errors"

	"solidmount/internal/sec"
)

const WinFspDownloadURL = "https://winfsp.dev/rel/"

type MountSession struct{}

func Mount(v *sec.Vault, mountPoint string) (*MountSession, error) {
	return nil, errors.New("virtual drive mounting is only supported on Windows")
}

func (s *MountSession) MountPoint() string { return "" }
func (s *MountSession) Unmount() error     { return nil }
