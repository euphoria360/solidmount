# SolidMount

Mount, inspect, decrypt, and encrypt **Solid Explorer** (Android) `.sec` encrypted folders and files on **Windows** and **Linux**.

SolidMount is written in zero-dependency pure Go and ships as tiny, portable native binaries—no Python, Java, Electron, or runtime frameworks required.

## Features

- **Full Solid Explorer Format Support**:
  - **v3.6+ vaults**: `PBKDF2-HMAC-SHA256` (100,001 iterations), `HMAC-SHA256` verifier, `HKDF-SHA256` + `AES-256-SIV` filenames, `AES-256-CTR` file contents.
  - **Legacy vaults**: `PBKDF2-HMAC-SHA1` (1,024 iterations), legacy AES-CTR verifier, `mulisg` / AES-CTR filenames.
  - **Single `.sec` files** as well as encrypted folders.
- **Windows Desktop GUI (`solidmount.exe`)**:
  - Native Windows 10/11 interface (High-DPI, Light/Dark mode, modern Explorer folder picker, zero console window).
  - **Read-Only (Safe)** or **Read / Write (Sync back)** mode selectable in the GUI.
  - **Inspect / Verify** password check, **Vault Details** summary, and collapsible **Activity Log**.
- **Cross-Platform CLI (`solidmount-cli.exe` on Windows, `solidmount` on Linux)**:
  - `mount`, `ls`, `info`, `decrypt`, `encrypt`, `version`.
  - Pure-Go `/dev/fuse` backend on Linux (`CGO_ENABLED=0` static binaries—runs on **glibc**, **musl / Alpine**, and **OpenWrt** across `amd64`, `arm64`/ARMv8, and `armv7`).

## Download

Grab the prebuilt archive for your platform from the **[Releases](../../releases)** page:

| Platform | Architecture | Archive | Notes |
| --- | --- | --- | --- |
| Windows | x64 (`amd64`) | `solidmount-vX.Y.Z-windows-amd64.zip` | Includes GUI + CLI |
| Windows | ARM64 (`arm64`) | `solidmount-vX.Y.Z-windows-arm64.zip` | Includes GUI + CLI |
| Linux (glibc & musl) | x64 (`amd64`) | `solidmount-vX.Y.Z-linux-amd64.tar.gz` | Static CLI + FUSE |
| Linux (glibc & musl) | ARM64 / ARMv8 | `solidmount-vX.Y.Z-linux-arm64.tar.gz` | Static CLI + FUSE |
| Linux (glibc & musl) | ARMv7 | `solidmount-vX.Y.Z-linux-armv7.tar.gz` | Static CLI + FUSE (OpenWrt / Pi) |

## Prerequisites for Mounting

- **Windows**: Install the official **[WinFsp](https://winfsp.dev/rel/)** driver once. (CLI commands `ls`, `info`, `decrypt`, and `encrypt` work even without WinFsp.)
- **Linux**: Requires kernel FUSE support (`/dev/fuse` + `fusermount3`/`fusermount` for non-root users, or `kmod-fuse` as `root` on OpenWrt/Alpine).

## Usage

### Windows GUI
Double-click `solidmount.exe`, select your `.sec` folder, enter the password, choose a drive letter and **Read-Only** or **Read / Write**, then click **Mount Drive** (or **Inspect / Verify** to check the password and view vault details without mounting).

### CLI (Windows & Linux)

```bash
# Mount read-only (default)
# Windows:
solidmount-cli.exe mount "C:\path\to\folder.sec" S: -p "your_password" --ro
# Linux:
mkdir -p /mnt/vault
./solidmount mount /path/to/folder.sec /mnt/vault -p "your_password" --ro

# Mount read/write (changes sync back as valid Solid Explorer .sec files)
./solidmount mount /path/to/folder.sec /mnt/vault -p "your_password" --rw

# Verify password & inspect vault format/size
./solidmount info /path/to/folder.sec -p "your_password"

# List decrypted files without mounting
./solidmount ls /path/to/folder.sec -p "your_password"

# Decrypt an entire .sec folder or single .sec file
./solidmount decrypt /path/to/folder.sec /path/to/output -p "your_password"

# Encrypt a folder or file in Solid Explorer v3.6+ format
./solidmount encrypt /path/to/plain_folder /path/to/vault.sec -p "your_password"
```

> Tip: To avoid putting passwords in shell history, omit `-p` to prompt interactively or pass `--password-env MY_VAULT_PASS`.

## Building from Source

Requires Go 1.19+ (zero external dependencies):

```bash
# Run unit tests
go test -v ./...

# Windows (GUI + CLI)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w -H=windowsgui" -o solidmount.exe ./cmd/solidmount
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o solidmount-cli.exe ./cmd/solidmount-cli

# Linux static (musl / Alpine / OpenWrt / glibc)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o solidmount ./cmd/solidmount-cli
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o solidmount ./cmd/solidmount-cli
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -ldflags="-s -w" -o solidmount ./cmd/solidmount-cli
```

## License

[MIT](LICENSE)
