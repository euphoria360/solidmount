//go:build linux

package main

import (
	"solidmount/internal/fuse"
	"solidmount/internal/sec"
)

type activeMount interface {
	MountPoint() string
	Unmount() error
}

func mountVault(v *sec.Vault, mountPoint string) (activeMount, error) {
	return fuse.Mount(v, mountPoint)
}
