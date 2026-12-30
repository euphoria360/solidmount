//go:build windows

package main

import (
	"solidmount/internal/sec"
	"solidmount/internal/winfsp"
)

type activeMount interface {
	MountPoint() string
	Unmount() error
}

func mountVault(v *sec.Vault, mountPoint string) (activeMount, error) {
	return winfsp.Mount(v, mountPoint)
}
