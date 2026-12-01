# Installation

There are three ways to install yeyo. The installer script is the quickest; a
manual download gives you full control; building from source works anywhere
Rust and libpcap do.

## Install script

**Linux and macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | sh
```

**Windows** (PowerShell; install [Npcap](#windows) first):

```powershell
irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
```

The script detects your operating system and CPU, downloads the matching
archive from the latest release, verifies it against the release's
`SHA256SUMS`, and installs `yeyo`:

| Platform      | Installs to                          | Notes                                   |
|---------------|--------------------------------------|-----------------------------------------|
| Linux, macOS  | `/usr/local/bin/yeyo`                | Asks for your password if it needs `sudo` |
| Windows       | `%LOCALAPPDATA%\Programs\yeyo\yeyo.exe` | Adds that folder to your user `Path`  |

If the download doesn't match its checksum, nothing is installed.

**To update**, run the same command again. It replaces yeyo only when the
release differs from what you have, and says what changed:

```text
yeyo-install: updated yeyo 0.1.1 -> yeyo 0.2.0 at /usr/local/bin/yeyo
```

Three environment variables change what it does:

| Variable           | Effect                                           | Example            |
|--------------------|--------------------------------------------------|--------------------|
| `YEYO_INSTALL_DIR` | Install to (or remove from) this folder instead  | `$HOME/.local/bin` |
| `YEYO_VERSION`     | Install this release instead of the latest       | `v0.1.1`           |
| `YEYO_UNINSTALL`   | Set to `1` to remove yeyo                        | `1`                |

```bash
curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | YEYO_VERSION=v0.1.1 sh
```

```powershell
$env:YEYO_VERSION = 'v0.1.1'; irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
```

In PowerShell, a `$env:` setting lasts until you close the window, so later
runs in that window use it too. Clear it with `Remove-Item env:YEYO_VERSION`
(or `env:YEYO_UNINSTALL`, `env:YEYO_INSTALL_DIR`).

On Linux and macOS, pick a folder that `sudo` can also find (see
[Troubleshooting](../troubleshooting.md#sudo-yeyo-command-not-found)). On
Windows, if Npcap isn't installed yet, the script still installs yeyo and
tells you to add Npcap before running it.

To read the script before running it, open
[install.sh](https://github.com/dem0nk/yeyo/blob/master/install.sh) or
[install.ps1](https://github.com/dem0nk/yeyo/blob/master/install.ps1).

## Manual download

Every [release](https://github.com/dem0nk/yeyo/releases/latest) has an
archive for six machines:

| File                      | Machine                                     |
|---------------------------|---------------------------------------------|
| `yeyo-linux-amd64.tar.gz` | Linux, x86-64                               |
| `yeyo-linux-arm64.tar.gz` | Linux, ARM64 (Raspberry Pi 4 and 5, AWS Graviton) |
| `yeyo-macos-amd64.tar.gz` | Mac with an Intel chip                      |
| `yeyo-macos-arm64.tar.gz` | Mac with Apple silicon (M1 and later)       |
| `yeyo-windows-amd64.zip`  | Windows, x86-64                             |
| `yeyo-windows-arm64.zip`  | Windows on ARM                              |

Not sure which one you need? On Linux and macOS, `uname -sm` prints, for
example, `Linux x86_64` (amd64) or `Darwin arm64` (Apple silicon). On Windows,
**Settings → System → About** shows "x64-based processor" or "ARM-based
processor".

Each archive contains the `yeyo` binary (`yeyo.exe` on Windows), the README
and both licenses.

### Linux

The Linux binaries are static: they carry everything they need, libpcap
included, and run on any distribution.

```bash
curl -LO https://github.com/dem0nk/yeyo/releases/latest/download/yeyo-linux-amd64.tar.gz
tar -xzf yeyo-linux-amd64.tar.gz
sudo mv yeyo-linux-amd64/yeyo /usr/local/bin/
yeyo -V
```

### macOS

```bash
curl -LO https://github.com/dem0nk/yeyo/releases/latest/download/yeyo-macos-arm64.tar.gz
tar -xzf yeyo-macos-arm64.tar.gz
sudo mv yeyo-macos-arm64/yeyo /usr/local/bin/
yeyo -V
```

yeyo isn't signed with an Apple developer certificate. If you download the
archive with a browser instead of `curl`, macOS refuses to start it. See
[Troubleshooting](../troubleshooting.md#macos-yeyo-cannot-be-opened) for the
one-line fix.

### Windows

1. Install [Npcap](https://npcap.com/#download), the capture driver Wireshark
   also uses. Keep **Install Npcap in WinPcap API-compatible Mode** ticked:
   yeyo loads Npcap's `wpcap.dll`.
2. Unzip `yeyo-windows-amd64.zip` (or `-arm64`) to a folder such as
   `C:\Tools\yeyo`.
3. To run yeyo from any folder, add that folder to your `Path`: open Start,
   search for **Edit environment variables for your account**, select `Path`,
   then **New**.
4. Open a new Windows Terminal and run `yeyo -D`.

### Verify a download

Each release has a `SHA256SUMS` file. Download it next to your archive and
run:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS
```

On Windows, compare the output of
`Get-FileHash yeyo-windows-amd64.zip` with the matching line in `SHA256SUMS`.

## Build from source

You need [Rust](https://rustup.rs) and libpcap's development files.

| Platform        | Install libpcap                                    |
|-----------------|----------------------------------------------------|
| macOS           | `xcode-select --install` (libpcap ships with macOS) |
| Debian, Ubuntu  | `sudo apt install libpcap-dev`                     |
| Fedora          | `sudo dnf install libpcap-devel`                   |
| Arch            | `sudo pacman -S libpcap`                           |
| Alpine          | `apk add libpcap-dev`                              |
| Windows         | Npcap, plus the [Npcap SDK](https://npcap.com/#download); set `LIBPCAP_LIBDIR` to the SDK's `Lib\x64` folder (`Lib\ARM64` on Windows on ARM) |

Then:

```bash
cargo install --git https://github.com/dem0nk/yeyo
```

This builds yeyo and puts it in `~/.cargo/bin`, which rustup adds to your
`PATH`. To build from a clone instead:

```bash
git clone https://github.com/dem0nk/yeyo.git
cd yeyo
cargo build --release          # binary at target/release/yeyo
```

## Check it works

```bash
yeyo -V      # prints the version
yeyo -D      # lists capture interfaces; the default is marked
```

If `yeyo -D` prints your interfaces, you're ready for
[your first capture](first-capture.md).

## Uninstall

If you used the install script, run it with `YEYO_UNINSTALL=1`:

```bash
curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | YEYO_UNINSTALL=1 sh
```

```powershell
$env:YEYO_UNINSTALL = 1; irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
```

On Windows, once the folder is empty it's deleted and removed from your user
`Path`. Set `YEYO_INSTALL_DIR` too if you installed somewhere else. Then, in
that PowerShell window, run `Remove-Item env:YEYO_UNINSTALL`, so the next
install command doesn't uninstall again.

Otherwise, remove it by hand:

- **Linux and macOS:** `sudo rm /usr/local/bin/yeyo`
- **Windows:** delete the folder holding `yeyo.exe`, then remove it from your
  user `Path` (Start → "Edit environment variables for your account" →
  `Path`).
- **Built with Cargo:** `cargo uninstall yeyo`
