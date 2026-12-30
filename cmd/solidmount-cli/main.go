package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"solidmount/internal/gui"
	"solidmount/internal/sec"
)

const appVersion = "1.3.1"

func main() {
	// Double-clicking solidmount.exe on Windows with no args launches the native GUI.
	if len(os.Args) < 2 {
		if runtime.GOOS == "windows" {
			gui.HideConsole()
			if err := gui.Run(); err != nil {
				fmt.Fprintf(os.Stderr, "GUI error: %v\n", err)
				os.Exit(1)
			}
			return
		}
		printUsage()
		return
	}

	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]

	var err error
	switch cmd {
	case "gui":
		if runtime.GOOS == "windows" {
			gui.HideConsole()
		}
		err = gui.Run()
	case "mount":
		err = cmdMount(args)
	case "ls", "list":
		err = cmdList(args)
	case "info":
		err = cmdInfo(args)
	case "decrypt":
		err = cmdDecrypt(args)
	case "encrypt":
		err = cmdEncrypt(args)
	case "version", "-v", "--version":
		fmt.Printf("SolidMount v%s\n", appVersion)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`SolidMount v%s — Portable Solid Explorer (.sec) Mounter & CLI

Usage:
  solidmount-cli                                          Launch native Windows GUI
  solidmount-cli gui                                      Launch native Windows GUI
  solidmount-cli mount   <vault.sec> <drive:> [flags]     Mount encrypted folder as a Windows drive
  solidmount-cli ls      <vault.sec> [flags]              List decrypted files inside a .sec folder
  solidmount-cli info    <vault.sec> [flags]              Show detected vault format (v3.6+ SIV vs Legacy)
  solidmount-cli decrypt <src.sec> <dst> [flags]          Decrypt a .sec folder or single .sec file
  solidmount-cli encrypt <src> <dst.sec> [flags]          Encrypt a folder or file (Solid Explorer v3.6+ format)
  solidmount-cli version                                  Print version

Common Flags:
  -p <password>              Vault password (if omitted, prompts interactively)
  --password-env <VAR>       Read vault password from environment variable
  --ro                       Mount read-only (default for 'mount')
  --rw                       Mount read/write (changes sync back as valid .sec files)
`, appVersion)
}

// reorderFlags allows flags to appear before or after positional arguments (GNU-style).
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

var commonValueFlags = map[string]bool{
	"p":            true,
	"password-env": true,
}

func resolvePassword(passFlag, envFlag string) (string, error) {
	if passFlag != "" {
		return passFlag, nil
	}
	if envFlag != "" {
		v := os.Getenv(envFlag)
		if v == "" {
			return "", fmt.Errorf("environment variable %s is empty", envFlag)
		}
		return v, nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cmdMount(args []string) error {
	fs := flag.NewFlagSet("mount", flag.ContinueOnError)
	pass := fs.String("p", "", "vault password")
	passEnv := fs.String("password-env", "", "env var containing password")
	ro := fs.Bool("ro", true, "mount read-only")
	rw := fs.Bool("rw", false, "mount read/write")
	if err := fs.Parse(reorderFlags(args, commonValueFlags)); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("usage: solidmount mount <vault.sec> <mountpoint_or_drive> [-p pass] [--ro|--rw]")
	}
	vaultDir := fs.Arg(0)
	drive := fs.Arg(1)
	readOnly := *ro && !*rw

	pw, err := resolvePassword(*pass, *passEnv)
	if err != nil {
		return err
	}

	v, err := sec.OpenVault(vaultDir, pw, readOnly)
	if err != nil {
		return err
	}
	info := v.Info()
	mode := "Read-Only"
	if !readOnly {
		mode = "Read/Write"
	}
	fmt.Printf("Unlocked vault: %s (%s, %s)\n", info.RootDir, info.NameMode, info.KDF)

	sess, err := mountVault(v, drive)
	if err != nil {
		return err
	}
	fmt.Printf("Mounted at %s [%s]. Press Ctrl+C to unmount cleanly.\n", sess.MountPoint(), mode)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\nUnmounting...")
	return sess.Unmount()
}

func cmdInfo(args []string) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	pass := fs.String("p", "", "vault password")
	passEnv := fs.String("password-env", "", "env var containing password")
	if err := fs.Parse(reorderFlags(args, commonValueFlags)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: solidmount info <vault.sec> [-p pass]")
	}
	pw, err := resolvePassword(*pass, *passEnv)
	if err != nil {
		return err
	}
	v, err := sec.OpenVault(fs.Arg(0), pw, true)
	if err != nil {
		return err
	}
	info := v.Info()
	fmt.Printf("Vault:     %s\n", info.RootDir)
	fmt.Printf("KDF:       %s\n", info.KDF)
	fmt.Printf("Verifier:  %s\n", info.VerifierMode)
	fmt.Printf("Filenames: %s\n", info.NameMode)
	if info.KeyFileRaw != "" {
		fmt.Printf("Key File:  %s (decrypts to %s)\n", info.KeyFileRaw, sec.KeyFileName)
	}
	if st, serr := v.Stats(); serr == nil {
		fmt.Printf("Contents:  %d file(s), %d folder(s), %d bytes plaintext\n", st.Files, st.Dirs, st.TotalBytes)
	}
	return nil
}

func cmdList(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	pass := fs.String("p", "", "vault password")
	passEnv := fs.String("password-env", "", "env var containing password")
	if err := fs.Parse(reorderFlags(args, commonValueFlags)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: solidmount ls <vault.sec> [-p pass]")
	}
	pw, err := resolvePassword(*pass, *passEnv)
	if err != nil {
		return err
	}
	v, err := sec.OpenVault(fs.Arg(0), pw, true)
	if err != nil {
		return err
	}
	var walk func(vdir string) error
	walk = func(vdir string) error {
		entries, err := v.ReadDir(vdir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := e.Name
			if vdir != "" {
				p = vdir + "/" + e.Name
			}
			if e.IsDir {
				fmt.Printf("[DIR]  %s/\n", p)
				if err := walk(p); err != nil {
					return err
				}
			} else {
				fmt.Printf("%10d  %s\n", e.Size, p)
			}
		}
		return nil
	}
	return walk("")
}

func cmdDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	pass := fs.String("p", "", "vault password")
	passEnv := fs.String("password-env", "", "env var containing password")
	if err := fs.Parse(reorderFlags(args, commonValueFlags)); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("usage: solidmount decrypt <src.sec> <dst> [-p pass]")
	}
	src, dst := fs.Arg(0), fs.Arg(1)
	pw, err := resolvePassword(*pass, *passEnv)
	if err != nil {
		return err
	}
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if st.IsDir() {
		v, err := sec.OpenVault(src, pw, true)
		if err != nil {
			return err
		}
		n, err := v.DecryptToDir(dst)
		if err != nil {
			return err
		}
		fmt.Printf("Decrypted %d file(s) to %s\n", n, dst)
		return nil
	}
	if dstSt, err := os.Stat(dst); err == nil && dstSt.IsDir() {
		base := strings.TrimSuffix(filepath.Base(src), ".sec")
		dst = filepath.Join(dst, base)
	}
	kdf, ver, err := sec.DecryptSingleFile(src, dst, pw)
	if err != nil {
		return err
	}
	fmt.Printf("Decrypted single file to %s (%s, %s)\n", dst, kdf, ver)
	return nil
}

func cmdEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	pass := fs.String("p", "", "vault password")
	passEnv := fs.String("password-env", "", "env var containing password")
	if err := fs.Parse(reorderFlags(args, commonValueFlags)); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return fmt.Errorf("usage: solidmount encrypt <src> <dst.sec> [-p pass]")
	}
	src, dst := fs.Arg(0), fs.Arg(1)
	pw, err := resolvePassword(*pass, *passEnv)
	if err != nil {
		return err
	}
	st, err := os.Stat(src)
	if err != nil {
		return err
	}
	if st.IsDir() {
		n, err := sec.EncryptFromDir(src, dst, pw)
		if err != nil {
			return err
		}
		fmt.Printf("Encrypted %d file(s) into Solid Explorer v3.6+ vault %s\n", n, dst)
		return nil
	}
	if err := sec.EncryptSingleFile(src, dst, pw); err != nil {
		return err
	}
	fmt.Printf("Encrypted single file to %s\n", dst)
	return nil
}
