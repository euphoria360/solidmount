//go:build !windows && !linux

package main

import (
	"errors"

	"solidmount/internal/sec"
)

type activeMount interface {
	MountPoint() string
	Unmount() error
}

func mountVault(v *sec.Vault, mountPoint string) (activeMount, error) {
	return nil, errors.New("virtual filesystem mounting is supported on Windows (WinFsp) and Linux (FUSE)")
}
