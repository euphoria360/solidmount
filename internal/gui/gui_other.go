//go:build !windows

package gui

import "errors"

func HideConsole() {}

func Run() error {
	return errors.New("GUI mode is only supported on Windows; use CLI subcommands (ls, info, decrypt, encrypt)")
}
