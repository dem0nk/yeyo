# Installers

A release is six archives on a web page. To use one, a person has to know
which archive fits their machine, download it, ideally check it against
`SHA256SUMS`, unpack it, move the binary somewhere their shell looks for
programs, and make it executable. Each step is easy; together they're a
reason not to try a tool.

yeyo replaces them with one command per operating system:

```bash
curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | sh
```

```powershell
irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
```

Shell scripts have a bad name: easy to write, easy to get subtly wrong.
These two are short, and each line answers a specific way an install can
fail on someone else's machine. The most surprising line is the last one in
`install.sh`, and the reason for it says a lot about what `curl … | sh`
actually does.

This chapter walks through both scripts, `install.sh` for Linux and macOS and
`install.ps1` for Windows, and the workflow that tests them on every
platform.

## What an installer has to get right

An installer runs once, on a machine its author has never seen, often with
administrator rights. So it has more ways to fail than most code, and its
failures are worse: a half-finished install can leave a broken `yeyo` on the
user's path. The list both scripts are built against:

| Requirement                         | How                                                       |
|-------------------------------------|-----------------------------------------------------------|
| pick the right archive              | detect the operating system and the CPU                   |
| work on minimal systems             | plain `sh`; `curl` or `wget`; `sha256sum` or `shasum`     |
| never install a damaged file        | verify the SHA-256 before touching anything               |
| never leave a half-done install     | download and check in a temporary folder; replace in one step |
| ask for administrator rights only when needed | `sudo` only for a folder the user can't write   |
| be safe to run twice                | a second run updates, or says nothing changed             |
| be reversible                       | `YEYO_UNINSTALL=1` removes what it installed              |
| say what happened                   | one `yeyo-install:` line per action; errors say how to fix them |

## How `curl … | sh` works

```text
curl -fsSL https://…/install.sh   |   sh
  │                               │    │
  │ downloads the script          │    └─ runs the text it reads
  │ and writes it to stdout       │       from stdin as a script
  │                               └─ a pipe: curl's stdout becomes sh's stdin
  │
  ├─ -f  fail on an HTTP error (404, 500) instead of printing the error page,
  │      which sh would then try to run
  ├─ -s  silent: no progress bar mixed into the output
  ├─ -S  but still show an error if one happens
  └─ -L  follow redirects
```

Piping a script into a shell means running code from the internet, which is
a fair thing to be cautious about. The script is short and plain on purpose,
so anyone can read it first, and the installation guide links to both
scripts for that reason. The URL points at `master`,
which only changes through reviewed pull requests (chapter 31).

## `install.sh`

### Plain `sh`

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L1-L15"><code>install.sh</code></a></p>

```sh
#!/bin/sh
# Installs, updates or removes yeyo on Linux or macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | sh
#
# Running it again updates yeyo to the latest release.
#
# Environment variables:
#   YEYO_INSTALL_DIR  where yeyo goes (default: /usr/local/bin)
#   YEYO_VERSION      a release tag such as v0.1.1 (default: the latest release)
#   YEYO_UNINSTALL=1  remove yeyo from YEYO_INSTALL_DIR instead

set -eu

REPO="dem0nk/yeyo"
```

The script is written for **POSIX** `sh`. POSIX (Portable Operating System
Interface) is the standard that defines what a Unix shell must support, and
`sh` is the one shell name every Unix-like system has. But which program
answers to `sh` differs: `dash` on Debian and Ubuntu, `bash` in a
compatibility mode on macOS, and BusyBox's `ash` on Alpine. Bash adds many
features, such as arrays and `[[ … ]]` tests, that the others don't have. A
script that uses one works on the author's Mac and fails on Alpine, which
doesn't install bash at all. So `install.sh` uses only what POSIX defines,
and the workflow checks that with a linter set to POSIX mode.

`set -eu` sets two options for the whole script:

- **`-e`**: stop as soon as a command fails, instead of carrying on with the
  next line as if it had worked.
- **`-u`**: treat reading a variable that was never set as an error, so a
  typo in a variable name stops the script instead of quietly becoming an
  empty string. A missing `$dir` in `rm -f "$dir/yeyo"` would otherwise
  turn into `rm -f "/yeyo"`.

The settings come in as environment variables, which is the only way to pass
options through `curl … | sh`: there's no command line to put flags on.
`YEYO_VERSION=v0.1.1 sh install.sh` sets one for a single run.

### Helpers

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L17-L44"><code>install.sh</code></a></p>

```sh
say() {
    printf 'yeyo-install: %s\n' "$*"
}

fail() {
    printf 'yeyo-install: error: %s\n' "$*" >&2
    exit 1
}

has() {
    command -v "$1" >/dev/null 2>&1
}

detect_os() {
    case "$(uname -s)" in
        Linux) echo linux ;;
        Darwin) echo macos ;;
        *) fail "unsupported operating system: $(uname -s) (yeyo runs on Linux, macOS and Windows)" ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64 | amd64) echo amd64 ;;
        aarch64 | arm64) echo arm64 ;;
        *) fail "unsupported CPU: $(uname -m) (yeyo is built for x86-64 and ARM64)" ;;
    esac
}
```

Every message starts with `yeyo-install:`, so in a long terminal session or
a CI log it's clear which program printed it. Errors go to stderr (`>&2`)
and end the script with exit code 1.

`printf` is used instead of `echo` because `echo`'s handling of backslashes
and of arguments like `-n` differs between shells; `printf '%s\n'` prints
its argument exactly, everywhere.

`has` asks whether a command exists. `command -v` prints a command's path
and succeeds if it exists, and fails if it doesn't; the output is thrown
away, so only the success or failure is used.

`uname` reports the system. `-s` gives the kernel's name and `-m` the
machine's CPU, and the names differ by system, which is why each `case` has
two spellings per answer:

| Machine                  | `uname -s` | `uname -m` | Archive                    |
|--------------------------|------------|------------|----------------------------|
| Ubuntu on a PC           | `Linux`    | `x86_64`   | `yeyo-linux-amd64.tar.gz`  |
| Raspberry Pi, 64-bit OS  | `Linux`    | `aarch64`  | `yeyo-linux-arm64.tar.gz`  |
| Mac with Apple silicon   | `Darwin`   | `arm64`    | `yeyo-macos-arm64.tar.gz`  |
| Intel Mac                | `Darwin`   | `x86_64`   | `yeyo-macos-amd64.tar.gz`  |
| FreeBSD                  | `FreeBSD`  | `amd64`    | stops: unsupported operating system |
| 32-bit Raspberry Pi OS   | `Linux`    | `armv7l`   | stops: unsupported CPU     |

`Darwin` is the name of the operating system core underneath macOS.

A subtle point: `detect_os` is called as `os="$(detect_os)"`, inside `$( )`,
which runs it in a **subshell**, a copy of the shell. When `fail` calls
`exit 1` there, it ends only the copy. The script continues only because
`set -e` sees the failed assignment and stops the main script too, and the
message reaches the user because it went to stderr, which `$( )` doesn't
capture.

### Downloading

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L46-L73"><code>install.sh</code></a></p>

```sh
download() {
    url="$1"
    out="$2"
    # Give up on a stalled connection instead of hanging, retrying a few times first.
    if has curl; then
        curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --speed-limit 1024 \
            --speed-time 30 --retry 3 --retry-delay 2 -o "$out" "$url"
    elif has wget; then
        # BusyBox wget, as on Alpine, has no --https-only or --tries; every URL here is https anyway.
        if wget --help 2>&1 | grep -q -- --https-only; then
            wget -q --https-only --timeout=30 --tries=3 -O "$out" "$url"
        else
            wget -q -T 30 -O "$out" "$url"
        fi
    else
        fail "neither curl nor wget is installed"
    fi
}

sha256_of() {
    if has sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif has shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        fail "neither sha256sum nor shasum is installed, so the download can't be verified"
    fi
}
```

macOS and most Linux distributions have `curl`; Alpine and some minimal
container images have only `wget`. The script uses whichever it finds.

The `curl` options:

| Option                          | Does                                                              |
|---------------------------------|-------------------------------------------------------------------|
| `--proto '=https'`              | allow only HTTPS, including after redirects; a redirect to plain `http://` fails |
| `--tlsv1.2`                     | refuse TLS (Transport Layer Security) versions older than 1.2     |
| `--connect-timeout 20`          | give up if no connection is made within 20 seconds                |
| `--speed-limit 1024 --speed-time 30` | give up if the transfer runs slower than 1 KiB/s for 30 seconds: a stalled connection |
| `--retry 3 --retry-delay 2`     | retry a failed transfer up to 3 times, 2 seconds apart            |
| `-o "$out"`                     | write to a file instead of stdout                                 |

Without the timeouts, a connection that stops sending would leave the
script waiting forever, with no message.

`wget` comes in two versions with different options. GNU wget has
`--https-only` and `--tries`; BusyBox wget, a cut-down version built into
the BusyBox toolkit that Alpine uses for its basic commands, has neither,
and fails on options it doesn't know. So the script asks: it prints
`wget --help` and looks for `--https-only` in it. `grep -q -- --https-only`
needs the `--`, which tells `grep` that what follows is the pattern even
though it starts with `-`, not another option.

`sha256_of` makes the same choice between `sha256sum` (Linux) and
`shasum -a 256` (macOS). Both print the hash, two spaces and the file name;
`cut -d' ' -f1` keeps the hash. If neither tool exists, the script stops
instead of installing without a check.

### Running as the folder's owner

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L75-L98"><code>install.sh</code></a></p>

```sh
# Runs a command directly, or with sudo when the folder isn't writable.
as_owner_of() {
    dir="$1"
    shift
    if [ -w "$dir" ]; then
        "$@"
    elif has sudo; then
        sudo "$@"
    else
        fail "$dir is not writable and sudo is not available; set YEYO_INSTALL_DIR to a folder you own"
    fi
}

uninstall() {
    dir="$1"
    target="$dir/yeyo"
    if [ ! -e "$target" ]; then
        say "yeyo is not installed in $dir; nothing to remove"
        return
    fi
    [ -w "$dir" ] || say "removing $target needs administrator rights; asking sudo"
    as_owner_of "$dir" rm -f "$target"
    say "removed $target"
}
```

The default install folder, `/usr/local/bin`, is on almost every user's
`PATH` and belongs to root. But with `YEYO_INSTALL_DIR=$HOME/bin`, no root is
needed, and running the whole script under `sudo` would be both unnecessary
and worse: files would be created as root in the user's own folder.

So only the one command that writes to the folder is raised, and only when
needed. `as_owner_of /usr/local/bin rm -f /usr/local/bin/yeyo` works like
this:

```text
arguments:  $1=/usr/local/bin  $2=rm  $3=-f  $4=/usr/local/bin/yeyo
dir="$1"      → dir=/usr/local/bin
shift         → drops $1: now $1=rm  $2=-f  $3=/usr/local/bin/yeyo
[ -w "$dir" ] → can this user write to /usr/local/bin?
     yes → "$@"       runs:  rm -f /usr/local/bin/yeyo
     no  → sudo "$@"  runs:  sudo rm -f /usr/local/bin/yeyo
```

`"$@"` expands to all the remaining arguments, each kept as one word even if
it contains spaces, so a path like `/Users/me/My Tools` survives intact.

Before asking `sudo`, the script says why, because a password prompt that
appears in the middle of an install script without explanation looks
suspicious, and should.

### Installing

`install_yeyo` does the main work. Its first part decides where to download
from:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L100-L132"><code>install.sh</code></a></p>

```sh
install_yeyo() {
    dir="$1"
    os="$(detect_os)"
    arch="$(detect_arch)"
    name="yeyo-$os-$arch"
    archive="$name.tar.gz"
    version="${YEYO_VERSION:-}"

    case "$version" in
        "") base="https://github.com/$REPO/releases/latest/download" ;;
        v*) base="https://github.com/$REPO/releases/download/$version" ;;
        *) fail "YEYO_VERSION must be a release tag such as v0.1.1, not '$version'" ;;
    esac

    has tar || fail "tar is not installed"
    has install || fail "install is not installed"

    tmp="$(mktemp -d 2>/dev/null || mktemp -d -t yeyo)"
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 130' INT TERM

    say "downloading $archive (${version:-latest})"
    download "$base/$archive" "$tmp/$archive" ||
        fail "could not download $base/$archive"
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS" ||
        fail "could not download $base/SHA256SUMS"

    expected="$(awk -v file="$archive" '$2 == file { print $1 }' "$tmp/SHA256SUMS")"
    [ -n "$expected" ] || fail "SHA256SUMS has no entry for $archive"
    actual="$(sha256_of "$tmp/$archive")"
    [ "$actual" = "$expected" ] ||
        fail "checksum mismatch for $archive (expected $expected, got $actual)"
    say "checksum verified"
```

**The version.** `${YEYO_VERSION:-}` means "the value of `YEYO_VERSION`, or
an empty string if it isn't set". Plain `$YEYO_VERSION` would stop the
script under `set -u` when the variable isn't set, which is the usual case.
An empty version uses GitHub's `latest` address (chapter 28); one starting
with `v` uses that release; anything else is rejected, because `0.1.1`
without the `v` would build a URL that returns 404 and an unhelpful
download error.

**A temporary folder.** `mktemp -d` creates a new, empty folder with a
random name that no other program is using. The `||` fallback is for older
macOS, whose `mktemp` needs a `-t` prefix.

**Cleaning up.** `trap 'rm -rf "$tmp"' EXIT` registers a command for the
shell to run when the script ends, however it ends: success, `fail`, or a
failed command under `set -e`. So the temporary folder is always removed.
`trap 'exit 130' INT TERM` handles Ctrl+C (the INT signal) and the TERM
signal by exiting, which in turn runs the `EXIT` trap. 130 is the usual
exit code for "stopped by Ctrl+C": 128 plus the signal's number, 2.

**Checking.** The two downloads go into the temporary folder, never straight
to the install folder. Then the expected hash comes from `SHA256SUMS`:

```text
SHA256SUMS:
aaf325b1…30466  yeyo-linux-amd64.tar.gz
6d37fdf7…6e14c  yeyo-linux-arm64.tar.gz
…

awk -v file="yeyo-linux-arm64.tar.gz" '$2 == file { print $1 }'
    awk splits each line on spaces: $1 = the hash, $2 = the file name
    line 1: $2 is yeyo-linux-amd64.tar.gz  ≠ file → nothing
    line 2: $2 is yeyo-linux-arm64.tar.gz  = file → print 6d37fdf7…6e14c
expected=6d37fdf7…6e14c
```

`awk` compares the whole name field, so `yeyo-linux-arm64.tar.gz` can't
match a longer name that merely contains it, as `grep` could. If there's no
entry, or the hashes differ, the script stops before installing anything,
and the `EXIT` trap removes the download.

### Updating, or installing for the first time

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L134-L168"><code>install.sh</code></a></p>

```sh
    tar -xzf "$tmp/$archive" -C "$tmp"
    new="$tmp/$name/yeyo"
    [ -f "$new" ] || fail "$archive does not contain $name/yeyo"
    target="$dir/yeyo"

    old_version=""
    if [ -f "$target" ]; then
        if cmp -s "$new" "$target"; then
            say "$("$target" -V) is already installed at $target"
            return
        fi
        old_version="$("$target" -V 2>/dev/null || echo "an unknown version")"
    fi

    if [ ! -d "$dir" ] && ! mkdir -p "$dir" 2>/dev/null; then
        say "creating $dir needs administrator rights; asking sudo"
        has sudo || fail "cannot create $dir and sudo is not available; set YEYO_INSTALL_DIR to a folder you own"
        sudo mkdir -p "$dir"
    fi
    [ -w "$dir" ] || say "installing to $dir needs administrator rights; asking sudo"
    # install(1) gives the file to whoever runs it, not the owner recorded in the archive.
    as_owner_of "$dir" install -m 755 "$new" "$target"

    new_version="$("$target" -V)"
    if [ -n "$old_version" ]; then
        say "updated $old_version -> $new_version at $target"
    else
        say "installed $new_version to $target"
    fi
    case ":$PATH:" in
        *":$dir:"*) ;;
        *) say "note: $dir is not on your PATH; add it, or run $target" ;;
    esac
    say "capture needs root: run 'sudo yeyo', or see https://dem0nk.github.io/yeyo/getting-started/permissions.html"
}
```

Running the script again is how yeyo is updated, so the script has to tell
three situations apart:

```text
is there a file at $dir/yeyo?
   │
   ├─ no ─────────────────────────────▶ install       "installed yeyo 0.2.1 to …"
   │
   └─ yes: cmp -s new old  (byte-for-byte compare, silent)
          │
          ├─ identical ───────────────▶ do nothing    "yeyo 0.2.1 is already installed at …"
          │
          └─ different: run old -V ───▶ replace       "updated yeyo 0.2.0 -> yeyo 0.2.1 at …"
```

Comparing the files, rather than the version strings, also catches a
damaged or modified copy that still reports the right version: it differs
from the release, so it gets replaced. The old version is asked for before
it's replaced, so the message can say what changed. If the old file can't
run, the message says "an unknown version" instead of failing.

**`install(1)`.** The `(1)` is the Unix manual's way of saying "the command
`install`, from section 1 of the manual", to distinguish it from other
things with the same name. `install -m 755 new target` copies a file and
sets its permissions in one step: 755 means the owner can read, write and
run it, and everyone else can read and run it. It's used instead of `cp`
for the reason the comment gives. Files in a tar archive record the user ID
of whoever packed them, the CI runner's user. Extracting as root keeps that
ID, so `/usr/local/bin/yeyo` would belong to a stranger's user number.
`install` creates the file as the user running it, root under `sudo`.

**The `PATH` check.** `PATH` is the list of folders, separated by `:`, where
the shell looks for commands. If the install folder isn't on it, typing
`yeyo` won't work, so the script says so. The check puts a `:` on both
ends first so every entry is surrounded by colons:

```text
PATH=/usr/local/bin:/usr/bin:/bin     dir=/usr/local/bin
":$PATH:"  = ":/usr/local/bin:/usr/bin:/bin:"
pattern    = *":/usr/local/bin:"*     → matches: nothing to say

dir=/usr/local
pattern    = *":/usr/local:"*         → no match: ":/usr/local/bin:" doesn't contain it
             → "note: /usr/local is not on your PATH; …"
```

Without the added colons, `/usr/local` would match inside `/usr/local/bin`,
and the first and last entries would have no colon on one side.

### `main`, on the last line

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.sh#L170-L180"><code>install.sh</code></a></p>

```sh
main() {
    dir="${YEYO_INSTALL_DIR:-/usr/local/bin}"
    case "${YEYO_UNINSTALL:-}" in
        "" | 0) install_yeyo "$dir" ;;
        1) uninstall "$dir" ;;
        *) fail "YEYO_UNINSTALL must be 1 to remove yeyo, not '$YEYO_UNINSTALL'" ;;
    esac
}

# Everything runs from this last line, so a script cut off mid-download does nothing.
main "$@"
```

The whole script is function definitions, and only the last line runs
anything. That's deliberate, because of how `curl … | sh` works: `sh` reads
and runs the script *while* it's still arriving. If the connection drops
halfway, `sh` runs whatever arrived.

```text
connection drops after 60% of the script:

script written as plain commands         script written as functions + main
──────────────────────────────           ──────────────────────────────────
… commands up to the cut run             … only function definitions arrive
the 60% might include                    main "$@" never arrives
   rm -f "$dir/yeyo"                     → nothing runs; sh may report a
but not the install after it                syntax error on the cut-off line
→ yeyo removed and not replaced          → the system is untouched
```

`YEYO_UNINSTALL` accepts exactly `1`, or empty or `0` for an install.
Anything else, like `yes` or `true`, stops with an error, rather than
guessing what was meant and maybe installing when the user wanted removal.

### What it prints

From the installer workflow, on an Ubuntu runner that installs v0.1.0 into a
folder of its own, updates it, runs it again, and removes it:

```text
yeyo-install: downloading yeyo-linux-amd64.tar.gz (v0.1.0)
yeyo-install: checksum verified
yeyo-install: installed yeyo 0.1.0 to /home/runner/work/_temp/bin/yeyo
yeyo-install: note: /home/runner/work/_temp/bin is not on your PATH; add it, or run /home/runner/work/_temp/bin/yeyo
yeyo-install: capture needs root: run 'sudo yeyo', or see https://dem0nk.github.io/yeyo/getting-started/permissions.html
yeyo-install: downloading yeyo-linux-amd64.tar.gz (v0.1.1)
yeyo-install: checksum verified
yeyo-install: updated yeyo 0.1.0 -> yeyo 0.1.1 at /home/runner/work/_temp/bin/yeyo
…
yeyo-install: downloading yeyo-linux-amd64.tar.gz (v0.1.1)
yeyo-install: checksum verified
yeyo-install: yeyo 0.1.1 is already installed at /home/runner/work/_temp/bin/yeyo
yeyo-install: removed /home/runner/work/_temp/bin/yeyo
yeyo-install: yeyo is not installed in /home/runner/work/_temp/bin; nothing to remove
```

## `install.ps1`

The Windows script does the same job in PowerShell, with three differences
that come from Windows itself: how a piped script must fail, where programs
go, and Npcap.

### Throw, never exit

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.ps1#L12-L29"><code>install.ps1</code></a></p>

```powershell
# Errors are thrown rather than exiting, so a failure never closes the
# PowerShell window the script was piped into.

function Install-Yeyo {
    $ErrorActionPreference = 'Stop'
    # Invoke-WebRequest's progress bar slows downloads a lot on Windows PowerShell 5.1.
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = 'dem0nk/yeyo'

    function Say([string] $message) {
        Write-Host "yeyo-install: $message"
    }

    function Fail([string] $message) {
        throw "yeyo-install: error: $message"
    }
```

`irm … | iex` is short for `Invoke-RestMethod … | Invoke-Expression`:
download the script as text, then run that text **inside the current
PowerShell session**, not in a new one. That changes what `exit` means. In
`install.sh`, `exit 1` ends the `sh` process that `curl` piped into, and the
user's terminal stays open. In a script run by `iex`, `exit` ends the user's
own PowerShell session, and the window closes, taking the error message with
it.

So `Fail` **throws** instead. A thrown error stops the script and is printed
in red, and the window stays. The comment at the top is there so nobody
"simplifies" it into `exit 1` later.

Everything is inside one function, `Install-Yeyo`, called on the last line,
for the same reason as `main` in `install.sh`, and for one more: variables
set inside a function disappear when it returns. Run through `iex`, top-level
variables would stay in the user's session afterwards.

The first three lines set up the session:

| Line                                     | Why                                                            |
|------------------------------------------|----------------------------------------------------------------|
| `$ErrorActionPreference = 'Stop'`        | most PowerShell errors only print a message and carry on; this makes every error stop the script, like `set -e` |
| `$ProgressPreference = 'SilentlyContinue'` | the progress bar of `Invoke-WebRequest` slows downloads many times over in Windows PowerShell 5.1 |
| `SecurityProtocol … -bor Tls12`          | Windows PowerShell 5.1 may only offer old TLS versions, which GitHub refuses; this adds TLS 1.2 to whatever is already allowed |

Windows has two PowerShells: **Windows PowerShell 5.1**, built into every
Windows 10 and 11, and **PowerShell 7** (`pwsh`), installed separately. The
script has to work in both, since a user who opens "PowerShell" from the
Start menu gets 5.1.

### Which CPU, and is Npcap there?

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.ps1#L31-L56"><code>install.ps1</code></a></p>

```powershell
    # OSArchitecture reports the real CPU even when PowerShell runs under x64 emulation on ARM.
    $arch = $null
    try {
        $arch = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    } catch {
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }
    $cpu = switch ($arch) {
        { $_ -in 'X64', 'AMD64' } { 'amd64' }
        { $_ -in 'Arm64', 'ARM64' } { 'arm64' }
        default { Fail "unsupported CPU: $arch (yeyo is built for x86-64 and ARM64)" }
    }

    $dir = if ($env:YEYO_INSTALL_DIR) { $env:YEYO_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\yeyo' }
    $target = Join-Path $dir 'yeyo.exe'
    $system = Join-Path $env:SystemRoot 'System32'
    $npcap = (Test-Path (Join-Path $system 'Npcap\wpcap.dll')) -or (Test-Path (Join-Path $system 'wpcap.dll'))

    function Get-UserPath {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        @(if ($userPath) { $userPath -split ';' | Where-Object { $_ } })
    }

    function Test-SameFolder([string] $a, [string] $b) {
        $a.TrimEnd('\') -ieq $b.TrimEnd('\')
    }
```

Windows on ARM can run x64 programs through emulation, and an x64 PowerShell
asking "what CPU is this?" in the usual way is told `AMD64`: the emulated
answer. That would install the x64 yeyo on an ARM machine, where it would
run slowly under emulation and fail to load the ARM64 `wpcap.dll` (chapter
26). `OSArchitecture` reports the operating system's own architecture,
whatever the current program is emulated as. Older .NET versions, which Windows PowerShell 5.1 may run
on, don't have it, so the `catch` falls back to the environment variables
Windows sets for each process. `PROCESSOR_ARCHITEW6432` is set only in a
32-bit program running on 64-bit Windows, and then names the real
architecture; otherwise `PROCESSOR_ARCHITECTURE` does.

The two spellings in each `switch` arm cover both sources: .NET says `X64`
and `Arm64`, the environment variables say `AMD64` and `ARM64`. `-in`
compares without regard to case.

**The install folder** is `%LOCALAPPDATA%\Programs\yeyo`, inside the user's
own profile. That's where per-user programs go on Windows, and it needs no
administrator rights, so the script never asks for them.

**Npcap** is checked, not installed. Its installer needs the user's choices,
and yeyo can't make them. The script looks for `wpcap.dll` in the two places
Npcap puts it and remembers the answer, because without it, `yeyo.exe`
can't even start to report its version.

**The `Path`.** Windows keeps two `Path` variables: the machine's, shared by
every user and writable only by administrators, and the user's own. Windows
combines them for every new program. The script touches only the user's.
`Get-UserPath` returns it as a list, dropping empty entries left by a
trailing `;`. `@(…)` makes sure the result is always a list, even with zero
or one entry, because PowerShell otherwise turns a one-element list into a
plain string.

`Test-SameFolder` compares two paths the way Windows does: ignoring case
(`-ieq`, case-insensitive equals) and a trailing backslash, so
`C:\Users\me\AppData\Local\Programs\yeyo\` and `c:\users\me\appdata\local\programs\yeyo`
count as one folder. Without that, every update could add the same folder to
the `Path` again.

### Download, verify, install

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/install.ps1#L97-L160"><code>install.ps1</code></a></p>

```powershell
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("yeyo-install-" + [Guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $label = if ($version) { $version } else { 'latest' }
        Say "downloading $archive ($label)"
        $zip = Join-Path $tmp $archive
        $sums = Join-Path $tmp 'SHA256SUMS'
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $zip
            Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums
        } catch {
            Fail "could not download from ${base}: $($_.Exception.Message)"
        }

        $expected = $null
        foreach ($line in Get-Content $sums) {
            $fields = $line -split '\s+'
            if ($fields.Count -ge 2 -and $fields[1] -eq $archive) {
                $expected = $fields[0]
            }
        }
        if (-not $expected) {
            Fail "SHA256SUMS has no entry for $archive"
        }
        $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash
        if ($actual -ne $expected) {
            Fail "checksum mismatch for $archive (expected $expected, got $actual)"
        }
        Say 'checksum verified'

        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        $exe = Join-Path $tmp "$name\yeyo.exe"
        if (-not (Test-Path $exe)) {
            Fail "$archive does not contain $name\yeyo.exe"
        }

        $old = $null
        if (Test-Path $target) {
            if ((Get-FileHash $exe).Hash -eq (Get-FileHash $target).Hash) {
                $installed = if ($npcap) { & $target -V } else { 'yeyo' }
                Say "$installed is already installed at $target"
                return
            }
            # yeyo.exe can only report its version once Npcap is installed.
            $old = if ($npcap) { & $target -V } else { 'the previous yeyo' }
        }

        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            Copy-Item -Path $exe -Destination $target -Force
        } catch {
            Fail "could not write $target; close any running yeyo and try again ($($_.Exception.Message))"
        }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    $entries = Get-UserPath
    $onPath = $entries | Where-Object { Test-SameFolder $_ $dir }
    if (-not $onPath) {
        [Environment]::SetEnvironmentVariable('Path', (($entries + $dir) -join ';'), 'User')
        $env:Path = "$env:Path;$dir"
        Say "added $dir to your user Path; open a new terminal to use 'yeyo' there"
    }
```

The steps are those of `install.sh`, in PowerShell's words:

| Step                    | `install.sh`                    | `install.ps1`                                  |
|-------------------------|---------------------------------|------------------------------------------------|
| temporary folder        | `mktemp -d`                     | the temp path plus a new GUID (globally unique identifier), a random 128-bit name |
| always clean up         | `trap 'rm -rf …' EXIT`          | `try { … } finally { Remove-Item … }`          |
| find the expected hash  | `awk '$2 == file'`              | split each line on whitespace, compare field 1 |
| hash the download       | `sha256sum` or `shasum`         | `Get-FileHash -Algorithm SHA256`               |
| unpack                  | `tar -xzf`                      | `Expand-Archive`                               |
| same file already there | `cmp -s`                        | compare both files' hashes                     |
| put it in place         | `install -m 755` (maybe `sudo`) | `Copy-Item -Force`                             |

`finally` runs when the `try` block ends in any way, including through a
`throw` from `Fail` and through `return`, so the temporary folder is removed
in every case, like the `EXIT` trap.

`Get-FileHash` returns the hash in capital letters, and `SHA256SUMS` has
small ones. The comparison still works, because PowerShell's `-ne` and `-eq`
ignore case by default.

On Windows, a running program's file is locked and can't be replaced. If
yeyo is running while the user updates it, `Copy-Item` fails, and the
message says what to do instead of showing only the system's error.

The `Path` is updated in two places. `SetEnvironmentVariable(…, 'User')`
saves it for the future: new terminals will see it. `$env:Path = …` adds the
folder to the current session too, so `yeyo` works in this window right
away. Other windows that were already open keep their old `Path`, which is
why the message says to open a new terminal.

### What it prints

From the installer workflow on a Windows runner, which has no Npcap:

```text
yeyo-install: downloading yeyo-windows-amd64.zip (v0.1.0)
yeyo-install: checksum verified
yeyo-install: added C:\Users\runneradmin\AppData\Local\Programs\yeyo to your user Path; open a new terminal to use 'yeyo' there
yeyo-install: installed yeyo to C:\Users\runneradmin\AppData\Local\Programs\yeyo\yeyo.exe
yeyo-install: Npcap is not installed, so yeyo cannot start yet.
yeyo-install: Install it from https://npcap.com/#download with 'WinPcap API-compatible Mode' ticked.
yeyo-install: then run: yeyo -D
```

It says "installed yeyo", not "yeyo 0.1.0", because without Npcap it can't
run the binary to ask.

## Testing the installers

An installer can't be checked by reading it. The differences that break
installers are in the machines: which `sh`, which `wget`, which PowerShell,
whether `/usr/local/bin` exists. So the `installer` workflow runs both
scripts on real machines of each kind:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/installer.yml#L1-L33"><code>.github/workflows/installer.yml</code></a></p>

```yaml
name: installer

on:
  pull_request:
    paths: ["install.sh", "install.ps1", ".github/workflows/installer.yml"]
  push:
    branches: [master]
    paths: ["install.sh", "install.ps1", ".github/workflows/installer.yml"]
  # Also test each published release. A release made with GITHUB_TOKEN can't
  # start other workflows, so follow the release workflow's runs instead.
  workflow_run:
    workflows: [release]
    types: [completed]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  lint:
    if: github.event_name != 'workflow_run'
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: shellcheck install.sh
        run: shellcheck -s sh install.sh
      - name: PSScriptAnalyzer install.ps1
        shell: pwsh
        run: |
          Install-Module PSScriptAnalyzer -Force -Scope CurrentUser
          $found = Invoke-ScriptAnalyzer -Path install.ps1 -Severity Warning, Error -ExcludeRule PSAvoidUsingWriteHost
          $found | Format-Table -AutoSize RuleName, Line, Message
          if ($found) { throw "PSScriptAnalyzer found $($found.Count) problem(s)" }
```

`paths:` limits the workflow to changes that touch the scripts or the
workflow itself. A change to `src/` can't affect the installers, which
download published releases, not the code being changed.

A new release is the other thing that can break an install: an archive
packed wrongly, a missing `SHA256SUMS` line. So the workflow also runs after
each release. The obvious trigger, "a release was published", doesn't work
here. The release is created by the `release` workflow using its
`GITHUB_TOKEN`, and GitHub doesn't let events caused by that token start
other workflows, so that one run can't set off an endless chain of others.
**`workflow_run`** is the way around it: it starts this workflow whenever a
run of the named workflow, `release`, finishes, whatever the outcome.

That's more often than wanted, since `release` also runs on every pull
request. Each job's `if:` sorts it out:

```text
started by                          lint     unix, alpine, windows
pull request or push to master      runs     run
release run for a tag, succeeded    skipped  run: the new release is now "latest"
release run for a pull request      skipped  skipped
release run that failed             skipped  skipped
```

`github.event_name` is what started this run. When it's `workflow_run`,
`github.event.workflow_run` describes the `release` run that finished: its
`event` is `push` for a tag (a pull request's run says `pull_request`), and
its `conclusion` is `success` only if every job passed, publishing included.
`lint` never runs after a release, because a release doesn't change the
scripts.

The `lint` job is the scripts' Clippy:

- **shellcheck** finds shell mistakes: unquoted variables that split on
  spaces, `$( )` results that are never checked, and, with `-s sh`, any
  feature that isn't POSIX. This is what keeps bash features out of
  `install.sh`.
- **PSScriptAnalyzer** is the same for PowerShell. One rule is turned off:
  it warns about `Write-Host` because its output can't be piped to another
  command, but printing to the screen, not to a pipe, is exactly what `Say`
  is for.

### Real installs

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/installer.yml#L35-L76"><code>.github/workflows/installer.yml</code></a></p>

```yaml
  unix:
    name: unix (${{ matrix.os }})
    if: github.event_name != 'workflow_run' || (github.event.workflow_run.event == 'push' && github.event.workflow_run.conclusion == 'success')
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04, ubuntu-24.04-arm, macos-latest]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Use a folder of our own
        run: echo "YEYO_INSTALL_DIR=$RUNNER_TEMP/bin" >> "$GITHUB_ENV"
      - name: Install an old version
        run: |
          YEYO_VERSION=v0.1.0 sh install.sh
          "$YEYO_INSTALL_DIR/yeyo" -V | grep -qx "yeyo 0.1.0"
      - name: Update it
        run: |
          YEYO_VERSION=v0.1.1 sh install.sh | tee out.txt
          grep -q "updated yeyo 0.1.0 -> yeyo 0.1.1" out.txt
      - name: Installing the same version again changes nothing
        run: |
          YEYO_VERSION=v0.1.1 sh install.sh | tee out.txt
          grep -q "yeyo 0.1.1 is already installed" out.txt
      - name: Uninstall
        run: |
          YEYO_UNINSTALL=1 sh install.sh
          test ! -e "$YEYO_INSTALL_DIR/yeyo"
          YEYO_UNINSTALL=1 sh install.sh | tee out.txt
          grep -q "nothing to remove" out.txt
      - name: Latest release, piped, into /usr/local/bin with sudo, then removed
        env:
          YEYO_INSTALL_DIR: ""
        run: |
          cat install.sh | sh
          yeyo -V
          cat install.sh | YEYO_UNINSTALL=1 sh
          test ! -e /usr/local/bin/yeyo
      - name: Rejects bad settings
        run: |
          if YEYO_VERSION=0.1.1 sh install.sh; then exit 1; fi
          if YEYO_UNINSTALL=yes sh install.sh; then exit 1; fi
```

The steps are a scenario, each one starting from where the last left off:

```text
empty folder
   │  install v0.1.0           check: yeyo -V prints exactly "yeyo 0.1.0"
   ▼
v0.1.0 installed
   │  install v0.1.1           check: "updated yeyo 0.1.0 -> yeyo 0.1.1"
   ▼
v0.1.1 installed
   │  install v0.1.1 again     check: "already installed"
   ▼
v0.1.1 installed
   │  uninstall                check: the file is gone
   │  uninstall again          check: "nothing to remove"
   ▼
empty folder
   │  latest, piped, default folder (sudo)   check: yeyo -V runs from PATH
   │  uninstall, piped         check: /usr/local/bin/yeyo is gone
   ▼
bad settings                   check: both runs FAIL
```

The test uses v0.1.0 and v0.1.1 for the update steps, not the newest
release. Published releases never change, so these two are fixed test
inputs: the expected messages will be the same in a year. Only the "latest"
step depends on what's newest, and it checks nothing version-specific.

That step sets `YEYO_INSTALL_DIR` to an empty string, which
`${YEYO_INSTALL_DIR:-/usr/local/bin}` treats like unset, so it installs into
the real default folder. On the runners that needs `sudo` (which they allow
without a password), so it tests the `sudo` path, and `cat install.sh | sh`
tests the script read from a pipe, the way users run it.

The last step inverts the usual check. `if command; then exit 1; fi` fails
the step if the command *succeeds*: a script that accepted `0.1.1` or `yes`
would be the bug.

Two more jobs cover what the matrix can't:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/installer.yml#L78-L105"><code>.github/workflows/installer.yml</code></a></p>

```yaml
  alpine:
    # BusyBox sh and wget, no curl or bash.
    if: github.event_name != 'workflow_run' || (github.event.workflow_run.event == 'push' && github.event.workflow_run.conclusion == 'success')
    runs-on: ubuntu-24.04
    container: alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Install with BusyBox only
        run: |
          sh install.sh
          yeyo -V

  windows:
    name: windows (${{ matrix.os }}, ${{ matrix.shell }})
    if: github.event_name != 'workflow_run' || (github.event.workflow_run.event == 'push' && github.event.workflow_run.conclusion == 'success')
    strategy:
      fail-fast: false
      matrix:
        os: [windows-latest, windows-11-arm]
        shell: [pwsh, powershell]
    runs-on: ${{ matrix.os }}
    defaults:
      run:
        shell: ${{ matrix.shell }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      # Npcap can't be installed in CI, so yeyo.exe can't start here; check the
      # files, the messages and the Path instead. Write-Host output is stream 6.
```

**Alpine** runs the whole job inside an `alpine:3` container, pinned by
digest like the build image (chapter 27). `container:` does what the build
job's `docker run` did by hand. A plain Alpine image
has BusyBox's `sh` and `wget` and nothing else: no `curl`, no `bash`, no GNU
tools. If the script used anything else, this job would fail. It's also a
musl system, so `yeyo -V` there proves the static Linux binary runs on a
distribution very different from the Ubuntu runner that tested it.

**Windows** has two lists in its matrix, and GitHub runs every combination:

```text
               pwsh (PowerShell 7)     powershell (Windows PowerShell 5.1)
windows-latest       x64, 7                    x64, 5.1
windows-11-arm       ARM64, 7                  ARM64, 5.1
```

Four jobs, covering both CPUs and both PowerShells. `defaults: run: shell:`
sets which PowerShell every step uses. The ARM64 rows are the ones that test
the `OSArchitecture` detection.

The Windows steps follow the same scenario as `unix`, with checks adapted to
a machine without Npcap: whether `yeyo.exe` exists, whether the user `Path`
has the folder exactly once after an update, and whether it's gone after
uninstalling. Lines 114 to 122 of the workflow are the "exactly once" check:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/installer.yml#L114-L122"><code>.github/workflows/installer.yml</code></a></p>

```yaml
      - name: Update it, keeping one Path entry
        run: |
          $env:YEYO_VERSION = 'v0.1.1'
          $out = Get-Content -Raw install.ps1 | Invoke-Expression 6>&1 | Out-String
          $out
          if ($out -notmatch 'updated the previous yeyo -> yeyo') { throw "no update message" }
          $dir = Join-Path $env:LOCALAPPDATA 'Programs\yeyo'
          $count = @([Environment]::GetEnvironmentVariable('Path', 'User') -split ';' | Where-Object { $_ -eq $dir }).Count
          if ($count -ne 1) { throw "expected one Path entry for $dir, found $count" }
```

`Get-Content -Raw install.ps1 | Invoke-Expression` runs the script the same
way `irm … | iex` does, from the checked-out copy instead of from GitHub, so
the pull request's version is tested.

`6>&1` is needed to see the messages at all. PowerShell has several output
**streams**, numbered; `Write-Host` writes to stream 6, the information
stream, which is shown on screen but not passed down a pipeline. `6>&1`
redirects stream 6 into stream 1, the normal output, so `Out-String` can
collect the messages into `$out` for `-notmatch` to check.

## What to take away

- An installer turns six manual steps into one command, and each line
  answers a specific way an install fails on someone else's machine.
- `curl … | sh` runs the script while it downloads. Calling `main` on the
  last line means a script cut off mid-download defines functions and does
  nothing.
- Both scripts verify the archive against `SHA256SUMS` before installing,
  use `sudo` only when the folder isn't writable, and update yeyo when run
  again.
- `install.ps1` throws instead of exiting, so a failure never closes the
  window it was piped into.
- CI runs both scripts for real on every platform they support, whenever
  they change and after every release.

## Try it

1. Why `curl -f`? What would `sh` run without it on a 404?
2. `YEYO_INSTALL_DIR=$HOME/bin`, a folder the user owns. Is `sudo` used?
   Why not run the whole script with `sudo` anyway?
3. The download is cut off after 60% of `install.sh`. What runs?
4. `YEYO_UNINSTALL=yes`. What happens?
5. In `as_owner_of`, what is `"$@"` after `shift`, for
   `as_owner_of "/My Tools" rm -f "/My Tools/yeyo"`?
6. Why does `install.ps1` throw instead of calling `exit`?

<details>
<summary>Answers</summary>

1. `-f` fails on an HTTP error. Without it, curl prints the error page, and
   `sh` tries to run the HTML.
2. No: the folder is writable. Running everything as root would create files
   as root in the user's own folder.
3. Only function definitions arrive; `main "$@"` on the last line never does,
   so nothing runs and the system is untouched.
4. It stops with an error: only `1` (remove) or empty/`0` (install) are
   accepted, rather than guessing.
5. Three words: `rm`, `-f`, `/My Tools/yeyo`. The path stays one word,
   spaces and all.
6. The script is piped into `iex` in the user's own PowerShell window.
   `exit` would close that window; a thrown error stops the script and
   leaves the window open with the message.

</details>

<div class="next">

Next: [Documentation](documentation.md), the four places yeyo explains
itself, and the workflow that publishes two books as one site.

</div>
