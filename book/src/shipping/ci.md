# CI and cross-building

The checks in the last chapter only help if they run. Asking every
contributor to run four commands before every push works until someone
forgets once. **Continuous integration** (CI) removes the "someone": a server
runs the checks on every proposed change, and the change can't be merged
until they pass.

yeyo's CI also has a second job. A Rust program compiles to a binary for one
operating system and one kind of processor. yeyo is published for five
combinations, and someone has to build each one. CI builds them all, on
every change, so a change that breaks the Windows build is found the day it's
made rather than the day of a release.

YAML files and build matrices look like configuration, not engineering. But
every line here exists because of a concrete failure: a binary that wouldn't
start on another Linux distribution, a Windows on ARM machine missing a DLL,
an action that could be swapped under a release. Read each section as "what
went wrong, and what stops it happening again".

This chapter covers GitHub Actions, the CI service yeyo uses; the `lint`
workflow; the `release` workflow's five build jobs, one per platform; and the
repository rule that makes their results required.

## GitHub Actions

GitHub Actions runs **workflows**: files in `.github/workflows/`, written in
YAML (YAML Ain't Markup Language), a text format for nested lists and
key-value maps where indentation shows nesting. Four words cover how they
work:

```text
workflow   one .yml file; says WHEN to run (on: …) and WHAT (jobs: …)
  │
  ├── job      runs on one fresh machine; jobs run in parallel by default
  │     │
  │     ├── step   one command (run: …) or one reusable action (uses: …)
  │     ├── step
  │     └── step   steps run in order; a failing step stops the job
  │
  └── job
runner     the machine a job runs on: a fresh virtual machine that
           GitHub creates for the job and deletes afterwards
```

A fresh machine for every job means nothing carries over from the last run:
no leftover build files, no tool someone installed by hand. If a job passes,
it passes from a clean start, the same way a new contributor's first build
would.

yeyo has four workflows:

| Workflow        | Runs on                                       | Does                                         | Chapter |
|-----------------|-----------------------------------------------|----------------------------------------------|---------|
| `lint.yml`      | every pull request, every push to `master`    | formatting, Clippy, docs                     | 26      |
| `release.yml`   | every pull request, every `v*` tag            | test and build five platforms; publish on a tag | 26, 27 |
| `installer.yml` | changes to an install script; each release    | lint and run the install scripts             | 28      |
| `docs.yml`      | pushes to `master` that change the docs or book | build and publish the documentation site   | 29      |

A **pull request** (PR) is a request to merge one branch into another, here
into `master`, opened on GitHub. Chapter 31 describes how yeyo uses them.

## The `lint` workflow

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/lint.yml#L1-L37"><code>.github/workflows/lint.yml</code></a></p>

```yaml
name: lint

on:
  push:
    branches: [master]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  lint:
    name: lint
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0

      # Always the newest stable, so new lints show up here before they
      # surprise a contributor locally.
      - name: Install Rust and libpcap
        run: |
          rustup update stable --no-self-update
          rustup default stable
          rustup component add rustfmt clippy
          sudo apt-get update -q
          sudo apt-get install -yq libpcap-dev

      - name: Formatting
        run: cargo fmt --all --check

      # The same commands as CONTRIBUTING.md; any warning fails the job.
      - name: Clippy
        run: cargo clippy --all-targets --locked -- -D warnings

      - name: Docs
        run: RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
```

### When it runs

`on:` lists the **events** that start the workflow:

- `push` with `branches: [master]`: every commit that lands on `master`. In
  yeyo that's only ever a merged pull request (chapter 31), so this run
  confirms that the merged result still passes, not just the branch before
  merging.
- `pull_request`: every pull request, whenever it's opened or a new commit is
  pushed to it. This is the run that decides whether the PR may merge.
- `workflow_dispatch`: a "Run workflow" button on GitHub, for running it by
  hand.

### What it may do

`permissions: contents: read` limits the **token** the workflow gets. Each
run receives a temporary credential that lets it talk to GitHub's API as the
repository. By default that token can do a lot, including pushing commits.
The lint job only needs to download the code, so it's given read access and
nothing else. If a step were ever compromised, say by a malicious update to
a tool it installs, the token it could steal couldn't change the
repository. Every yeyo workflow starts from `contents: read` and adds only
what one job needs, as the `release` job will in the next chapter.

### The steps

`uses: actions/checkout@11d5960…` runs a published action, a reusable step
someone else wrote. `actions/checkout` copies the repository's code, at the
commit being tested, onto the runner. What follows the `@` says which
version of the action to run. Usually that's a name such as `@v4`; here it's
the action's exact commit, with the version it had, `v4.4.0`, as a comment.
"Pinning what CI runs", at the end of this chapter, explains why.

`run: |` runs a shell script. The `|` is YAML for "the following indented
lines are one block of text, line breaks kept", so the five lines under it
run as one script. The first three install the newest stable Rust and the
two components the job needs; the last two install libpcap's development
files, because Clippy compiles the code and the `pcap` crate needs the
library to link against (chapter 5).

The comment says why the job uses the newest stable Rust rather than a fixed
version. Each Rust release adds Clippy lints. A contributor who updates Rust
gets the new lints the next time they run Clippy; if CI ran an older Rust,
their code could fail locally while CI passed, and they'd have to fix lints
nobody else could see. Running the newest stable means CI finds them first.
The cost is that a new Rust release can turn a passing `master` red without
any change to yeyo. That's intended: it fails a lint job, never a release,
and the fix is usually one line.

Then the three checks from chapter 26, each in its own step. Separate steps
mean that when one fails, GitHub's page shows which: "Formatting" failed,
not "something in lint failed". A step fails when its command exits with a
non-zero code, and then the job stops and is marked failed.

### Why one job, on Linux

Formatting and lints don't depend on the platform the code will run on, as
long as the code is the same on every platform. yeyo's is: there is no
`#[cfg(windows)]` or `#[cfg(target_os = "macos")]` anywhere in `src/`, so
the code Clippy reads on Linux is all of it. Where platforms differ, inside
libpcap, Npcap and the operating systems' terminals, the difference is in
the crates yeyo depends on, not in yeyo. One Linux job is enough, and Linux
runners are the fastest to start.

## The `release` workflow

The `release` workflow does two jobs. The `build` job compiles, tests and
packs yeyo for every platform; it runs on every pull request, as a check.
The `release` job publishes those builds as a GitHub Release; it runs only
for a version tag (chapter 28). This section covers `build`.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L1-L37"><code>.github/workflows/release.yml</code></a></p>

```yaml
name: release

on:
  push:
    tags: ["v*"]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  build:
    name: build (${{ matrix.name }})
    strategy:
      fail-fast: false
      matrix:
        include:
          - name: linux-amd64
            os: ubuntu-24.04
            target: x86_64-unknown-linux-musl
          - name: linux-arm64
            os: ubuntu-24.04-arm
            target: aarch64-unknown-linux-musl
          - name: macos
            os: macos-latest
          - name: windows-amd64
            os: windows-latest
            target: x86_64-pc-windows-msvc
            npcap_lib: x64
          - name: windows-arm64
            os: windows-11-arm
            target: aarch64-pc-windows-msvc
            npcap_lib: ARM64
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
```

### Target triples

`target:` names a **target triple**, Rust's name for the platform a binary
is built for. Despite the name it has three or four parts:

```text
x86_64  -  unknown  -  linux  -  musl
  │          │          │         └─ environment: which C library and
  │          │          │            calling conventions (musl, gnu, msvc)
  │          │          └─ operating system
  │          └─ vendor (unknown = nobody in particular)
  └─ CPU architecture
```

The CPU (central processing unit) architecture decides which machine
instructions the binary contains. `x86_64` is the 64-bit Intel and AMD
instruction set, which yeyo's archives call `amd64`; `aarch64` is 64-bit
ARM, which they call `arm64`. A binary for one can't run on the other.

The five jobs, and the six archives they produce:

| Job              | Runner             | Target                         | Archive                           |
|------------------|--------------------|--------------------------------|-----------------------------------|
| `linux-amd64`    | Ubuntu, x86-64     | `x86_64-unknown-linux-musl`    | `yeyo-linux-amd64.tar.gz`         |
| `linux-arm64`    | Ubuntu, ARM64      | `aarch64-unknown-linux-musl`   | `yeyo-linux-arm64.tar.gz`         |
| `macos`          | macOS, Apple silicon | `aarch64-apple-darwin`, `x86_64-apple-darwin` | `yeyo-macos-arm64.tar.gz`, `yeyo-macos-amd64.tar.gz` |
| `windows-amd64`  | Windows, x86-64    | `x86_64-pc-windows-msvc`       | `yeyo-windows-amd64.zip`          |
| `windows-arm64`  | Windows 11, ARM64  | `aarch64-pc-windows-msvc`      | `yeyo-windows-arm64.zip`          |

### The matrix

Writing the same job five times would mean five copies to keep in step. A
**matrix** writes it once and runs it once per entry. Each entry under
`include:` is a set of values, and the job reads them with `${{ matrix.… }}`.

`${{ … }}` is an **expression**: GitHub replaces it with a value before the
job starts. So for the second entry,

```text
name: build (${{ matrix.name }})     →   name: build (linux-arm64)
runs-on: ${{ matrix.os }}            →   runs-on: ubuntu-24.04-arm
--target ${{ matrix.target }}        →   --target aarch64-unknown-linux-musl
```

Entries don't need the same keys. Only the Windows entries have
`npcap_lib`, and the `macos` entry has no `target` at all, because its step
builds two targets and names them itself.

`fail-fast: false` changes what happens when one entry fails. By default,
GitHub cancels the other entries as soon as one fails, to save time. For a
build matrix that's the wrong trade: if Windows fails, you still want to know
whether Linux and macOS pass, so you can tell a Windows-only problem from a
general one. With `fail-fast: false`, every entry runs to the end.

### One job, three kinds of step

Each platform builds differently, so the job's steps each start with an
`if:` that picks the platform it applies to:

```text
step                                    Linux   macOS   Windows
──────────────────────────────────────  ─────   ─────   ───────
checkout                                  ✓       ✓       ✓
Build and test (Linux, static)            ✓
Build, test and pack (macOS)                      ✓
Fetch the Npcap SDK (Windows)                             ✓
Build (Windows)                                           ✓
Check the C runtime is linked in                          ✓
Pack (Linux)                              ✓
Pack (Windows)                                            ✓
upload-artifact                           ✓       ✓       ✓
```

`runner.os` is the runner's operating system, `Linux`, `macOS` or `Windows`.
A step whose `if:` is false is skipped and counts as passed.

## Linux: one binary for every distribution

### The problem

A Linux program is rarely one self-contained file. It uses **shared
libraries**: files of compiled code, such as the C library and libpcap,
that the operating system loads when the program starts. A normal Rust
build for Linux links against **glibc**, the GNU C Library (GNU is the
project that wrote it; the name stands for "GNU's Not Unix"), and the
program then needs, on the user's machine:

- a glibc at least as new as the one it was built with, and
- `libpcap.so.1` installed, at a compatible version.

Ubuntu 24.04 has a newer glibc than Debian 11 or CentOS 8, so a binary built
on an Ubuntu 24.04 runner may refuse to start on either. And Alpine Linux
doesn't use glibc at all.

### The fix: link everything in

A **statically linked** binary contains the code of every library it uses.
It loads nothing at start-up, so it runs on any Linux kernel for its CPU,
whatever distribution is around it. glibc is designed to be linked
dynamically and does it badly statically; **musl**, a small C library
written to be linked statically, does it well. So yeyo's Linux builds target
`…-linux-musl`, and they're built on Alpine Linux, a distribution built on
musl, whose packages include static versions of their libraries.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L39-L52"><code>.github/workflows/release.yml</code></a></p>

```yaml
      # Alpine uses musl and ships a static libpcap, so the binary needs no
      # libraries on the user's machine and runs on any Linux distro.
      - name: Build and test (Linux, static)
        if: runner.os == 'Linux'
        run: |
          docker run --rm -v "$PWD":/src -w /src \
            -e PKG_CONFIG_ALL_STATIC=1 \
            rust:1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 sh -c '
              apk add -q libpcap-dev pkgconf musl-dev file &&
              cargo test --release --locked --target ${{ matrix.target }} &&
              cargo build --release --locked --target ${{ matrix.target }} &&
              file target/${{ matrix.target }}/release/yeyo | tee /dev/stderr |
                grep -Eq "statically linked|static-pie linked" &&
              target/${{ matrix.target }}/release/yeyo -V'
```

The runner is Ubuntu, but the build happens inside a **container**: an
isolated environment that runs another distribution's files on the same
kernel. `docker run` starts one:

```text
docker run
  --rm                         delete the container when it exits
  -v "$PWD":/src               make the checked-out code visible inside as /src
  -w /src                      start in /src
  -e PKG_CONFIG_ALL_STATIC=1   set this environment variable inside
  rust:1-alpine@sha256:…       the image: Alpine with Rust 1.x, one exact build
  sh -c '…'                    the command to run inside
```

The name `rust:1-alpine` on its own means the newest Rust 1.x, so the image
behind it changes with every Rust release. The `@sha256:…` after the name
fixes one exact image; "Pinning what CI runs" at the end of this chapter
explains how.

Because the code is shared through `-v`, the built binary appears in the
runner's own `target/` folder when the container exits, where the later
`Pack (Linux)` step finds it.

Inside, the commands are joined with `&&`, which runs the next command only
if the previous one succeeded, so the first failure ends the script with a
non-zero exit code and fails the step:

1. **`apk add`** installs, with Alpine's package manager, libpcap's
   development files (including the static `libpcap.a`), `pkgconf`, musl's
   headers and the `file` tool.
2. **`cargo test`** runs the whole suite, on the same target and in the same
   release mode as the binary that ships. Release mode turns on
   optimisations, and a bug that only appears when optimised would be missed
   by debug-mode tests.
3. **`cargo build`** builds the binary.
4. **`file … | grep`** checks the result really is static.
5. **`yeyo -V`** runs it once, proving it starts.

`PKG_CONFIG_ALL_STATIC=1` is what makes libpcap static. The `pcap` crate's
build script asks **pkg-config**, a tool that reports where a library is
and how to link it, for libpcap. This variable tells it to answer with the
static library, `libpcap.a`, instead of the shared `libpcap.so`. The
target's own default makes the C library static: Rust's musl targets link
musl statically unless told otherwise.

### Checking the result

Step 4 exists because a static build can silently become dynamic: a changed
image, a missing `.a` file, and pkg-config falls back to the shared library.
The build still succeeds, and the binary still runs on the runner, which has
libpcap. It only fails on a user's machine. So the step asks `file`, a tool
that identifies file types, what it built. Here is its real output from the
v0.2.1 release build:

```text
target/x86_64-unknown-linux-musl/release/yeyo: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=aa3d3d61d62f630cb432ad6a078b4548a7bd1e99, not stripped
target/aarch64-unknown-linux-musl/release/yeyo: ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, BuildID[sha1]=eb7f411cec434ff6f1d0220ec85410d682a7e8ff, not stripped
```

ELF (Executable and Linkable Format) is the Linux binary format; LSB (least
significant byte first) is little-endian, chapter 10's byte order; SYSV
(System V) names the conventions it follows. The part the check reads is
the linking: two different phrases, one per architecture.

A **PIE** (position-independent executable) can be loaded at a different
memory address each time it runs, which makes some attacks harder, because
an attacker can't know in advance where the code is. The x86-64 build is a
*static* PIE: still no libraries, but loadable anywhere. The ARM64 build is a
classic static executable. Both are what's wanted, so the `grep -E` pattern
accepts either. The first version of the check accepted only "statically
linked", and was changed in the same pull request when the x86-64 build
turned out to be a static PIE. A dynamic binary would print "dynamically
linked, interpreter /lib/ld-musl-…", match neither, and fail the step.

`tee /dev/stderr` copies `file`'s output into the job log before `grep -q`
reads it silently, so the log shows the line the check judged.

### Both architectures, natively

The ARM64 Linux job runs on `ubuntu-24.04-arm`, an ARM64 runner, so it can
run the tests and the binary on the processor they're for. Both Linux jobs
build **natively**: the machine that compiles is the kind that will run the
result.

## macOS: two architectures, one job

Macs come with two processors: Intel (x86-64) in older ones, Apple silicon
(ARM64) since 2020. yeyo ships an archive for each. GitHub's `macos-latest`
runners are Apple silicon.

The first versions of the workflow had two matrix entries, `macos-amd64` and
`macos-arm64`, both on `macos-latest`. They worked, but GitHub has far fewer
macOS runners than Linux ones, and every pull request asked for two. Jobs
sometimes waited 15 minutes for a free machine and were then cancelled. Pull
request #6 merged them into one job:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L54-L72"><code>.github/workflows/release.yml</code></a></p>

```yaml
      # GitHub's macOS runners are scarce, so one job builds both archives:
      # arm64 natively and x86-64 cross-compiled.
      - name: Build, test and pack (macOS)
        if: runner.os == 'macOS'
        run: |
          rustup target add x86_64-apple-darwin
          cargo test --release --locked --target aarch64-apple-darwin
          for pair in arm64:aarch64-apple-darwin amd64:x86_64-apple-darwin; do
            arch="${pair%%:*}"
            target="${pair#*:}"
            cargo build --release --locked --target "$target"
            bin="target/$target/release/yeyo"
            lipo -archs "$bin" | grep -qx "${arch/amd64/x86_64}"
            dir="yeyo-macos-$arch"
            mkdir "$dir"
            cp "$bin" README.md LICENSE-MIT LICENSE-APACHE "$dir/"
            tar -czf "$dir.tar.gz" "$dir"
          done
          target/aarch64-apple-darwin/release/yeyo -V
```

### Cross-compiling

Building the Intel binary on an ARM machine is **cross-compiling**: the
compiler runs on one architecture and produces code for another. Rust makes
this easy on macOS. `rustup target add x86_64-apple-darwin` downloads the
standard library pre-compiled for Intel Macs; Apple's linker already knows
both architectures, and the macOS libpcap that yeyo links against is
provided for both.

The tests run only for `aarch64`, the runner's own architecture. The Intel
build is checked in a weaker way: it compiles, it links, and the result is
what it claims to be.

### Trace: the loop

Each item in the `for` loop is a string with two names joined by `:`. The
shell's parameter expansion splits it:

| Expression              | Means                                         | First pass               | Second pass             |
|-------------------------|-----------------------------------------------|--------------------------|-------------------------|
| `$pair`                 |                                               | `arm64:aarch64-apple-darwin` | `amd64:x86_64-apple-darwin` |
| `${pair%%:*}`           | delete the longest `:*` match from the end    | `arm64`                  | `amd64`                 |
| `${pair#*:}`            | delete the shortest `*:` match from the start | `aarch64-apple-darwin`   | `x86_64-apple-darwin`   |
| `${arch/amd64/x86_64}`  | replace `amd64` with `x86_64` in `$arch`      | `arm64`                  | `x86_64`                |

`lipo -archs` prints the architectures inside a macOS binary (a macOS binary
can hold several, though yeyo's each hold one). Apple calls Intel `x86_64`
where yeyo's archives say `amd64`, so the last expansion translates before
`grep -qx` checks for an exact, whole-line match. On the second pass:

```text
cargo build --target x86_64-apple-darwin
    → target/x86_64-apple-darwin/release/yeyo
lipo -archs target/x86_64-apple-darwin/release/yeyo
    → x86_64
grep -qx x86_64          matches → exit 0, continue
mkdir yeyo-macos-amd64; cp …; tar -czf yeyo-macos-amd64.tar.gz yeyo-macos-amd64
```

If a mistake in the loop ever built the wrong target into the wrong archive,
`lipo` would print `arm64` on the `amd64` pass, `grep` would fail, and so
would the job.

The macOS binary isn't static: macOS doesn't support fully static programs,
and doesn't need to. Every Mac has the same system libraries, libpcap among
them, so a binary linked against them runs on any Mac new enough for Rust's
minimum version.

## Windows: the Npcap SDK and the C runtime

Windows has no libpcap. **Npcap**, from the makers of Nmap, provides the same
interface as a driver plus a library, `wpcap.dll`. A DLL (Dynamic Link
Library) is Windows' kind of shared library.

### Fetching the SDK

To link against `wpcap.dll`, the compiler needs its **import library**,
`wpcap.lib`, a small file that lists what the DLL provides. That comes in
the Npcap SDK (Software Development Kit), a zip of headers and import
libraries for developers:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L74-L93"><code>.github/workflows/release.yml</code></a></p>

```yaml
      # Npcap's free installer has no silent mode, so CI can't install the
      # wpcap.dll that yeyo and its tests load; Windows is build-only here.
      - name: Fetch the Npcap SDK (Windows)
        if: runner.os == 'Windows'
        shell: pwsh
        env:
          NPCAP_SDK: npcap-sdk-1.17.zip
          NPCAP_SDK_SHA256: ab7e1a6cb8d07427e0071ec11be380bd9d2bb19ae6ab3f5ede0698c301638258
        run: |
          Invoke-WebRequest "https://npcap.com/dist/$env:NPCAP_SDK" -OutFile npcap-sdk.zip
          $hash = (Get-FileHash npcap-sdk.zip -Algorithm SHA256).Hash
          if ($hash -ne $env:NPCAP_SDK_SHA256) { throw "Npcap SDK checksum mismatch: $hash" }
          Expand-Archive npcap-sdk.zip -DestinationPath npcap-sdk
          "LIBPCAP_LIBDIR=$PWD\npcap-sdk\Lib\${{ matrix.npcap_lib }}" >> $env:GITHUB_ENV

      - name: Build (Windows)
        if: runner.os == 'Windows'
        run: |
          rustup target add ${{ matrix.target }}
          cargo build --release --locked --target ${{ matrix.target }}
```

`shell: pwsh` runs the step in PowerShell, Windows' scripting shell. Line by
line:

1. **Download** a fixed SDK version, 1.17, from npcap.com.
2. **Hash** the file with SHA-256. SHA (Secure Hash Algorithm) 256 turns any
   file into a 256-bit number, written as 64 hexadecimal digits. Changing a
   single bit of the file changes the number completely, and nobody knows
   how to make a different file with the same number. So comparing the hash
   to one written in the workflow proves the download is byte-for-byte the
   file that was checked when the workflow was written.
3. **Stop** if they differ. If npcap.com were ever compromised, or the file
   replaced, the build would fail instead of linking unknown code into
   yeyo.
4. **Unzip.**
5. **Tell the next steps where `wpcap.lib` is.** `GITHUB_ENV` names a file;
   each `NAME=value` line appended to it becomes an environment variable in
   every later step of the job. The `pcap` crate's build script checks
   `LIBPCAP_LIBDIR` first and tells the linker to look in that folder. The
   SDK has one folder per architecture, which is why each Windows entry in
   the matrix carries `npcap_lib`, `x64` or `ARM64`.

### Why Windows is build-only

The comment above the step says it: Npcap's free edition has an installer
that needs someone to click through it, with no silent mode for scripts.
Without Npcap installed, `wpcap.dll` isn't on the runner, and Windows
refuses to start any program that imports a DLL it can't find, including
the test programs, which link the library. So on Windows, CI builds and
checks the binary but runs neither the tests nor `yeyo -V`. The same code
is tested on Linux and macOS, and nothing in `src/` is Windows-specific, so
what's left untested is the combination of yeyo with Npcap itself.

### The C runtime

Rust programs built with Microsoft's toolchain (the `msvc` in the target
triple, Microsoft Visual C++) use the **C runtime**, Microsoft's C
library, for a few basic functions. By default the program loads it at start
from a DLL, `VCRUNTIME140.dll`, which comes with the "Visual C++
Redistributable" package. Most Windows machines have it, because many
programs install it. Not all of them.

v0.1.0 linked it dynamically, and on a Windows on ARM machine it failed to
start: the only `VCRUNTIME140.dll` there was the x64 one, which an ARM64
program can't load, and Windows reported the error as `0xc000007b`. v0.1.1 fixed it with
this file:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.cargo/config.toml#L1-L7"><code>.cargo/config.toml</code></a></p>

```toml
# Link the C runtime into yeyo.exe, so it doesn't need VCRUNTIME140.dll: that
# DLL may be missing, or built for the wrong CPU on Windows on ARM.
[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "target-feature=+crt-static"]

[target.aarch64-pc-windows-msvc]
rustflags = ["-C", "target-feature=+crt-static"]
```

`.cargo/config.toml` holds settings for Cargo itself, read on every build in
the project. `[target.<triple>]` applies settings to one target only, here
the two Windows ones. `rustflags` are extra arguments for the compiler, and
`target-feature=+crt-static` turns on static linking of the CRT (C
runtime): its code goes into `yeyo.exe` instead of being loaded from a DLL.
The file is in the repository, so a contributor building on Windows gets the
same binary CI does.

### Checking the imports

Like the Linux static check, a setting like that can stop working without
any build failing, and a user would find out first. So the next step checks
the built file:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L95-L106"><code>.github/workflows/release.yml</code></a></p>

```yaml
      # yeyo.exe must load only Windows' own DLLs and Npcap's wpcap.dll; a C
      # runtime DLL dependency breaks it on machines without a matching copy.
      - name: Check the C runtime is linked in (Windows)
        if: runner.os == 'Windows'
        shell: pwsh
        run: |
          $exe = "target/${{ matrix.target }}/release/yeyo.exe"
          $text = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
          foreach ($dll in "VCRUNTIME140.dll", "api-ms-win-crt-") {
            if ($text.Contains($dll)) { throw "yeyo.exe still imports $dll" }
          }
          if (-not $text.Contains("wpcap.dll")) { throw "yeyo.exe does not import wpcap.dll" }
```

A Windows executable lists the DLLs it needs in an **import table**, and the
names are stored in the file as plain ASCII text. So instead of a special
tool, the step reads the whole file as text and searches it:

| Search for          | Should be | Because                                                       |
|---------------------|-----------|---------------------------------------------------------------|
| `VCRUNTIME140.dll`  | absent    | the C runtime DLL, the one that broke v0.1.0                  |
| `api-ms-win-crt-`   | absent    | the prefix of the "Universal CRT" DLLs, the other half of a dynamic C runtime |
| `wpcap.dll`         | present   | proves the search works: if this name weren't found, the method would be broken, and two "absent" results would mean nothing |

The third check is the important design point. A test that only checks for
absence passes when it's looking at the wrong file, or reading it wrongly.
Requiring one name that must be there makes the absent results believable.

## Packing

Each job ends by packing its binary with the README and both licence files,
and handing the archives to GitHub:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L108-L132"><code>.github/workflows/release.yml</code></a></p>

```yaml
      - name: Pack (Linux)
        if: runner.os == 'Linux'
        shell: bash
        run: |
          dir="yeyo-${{ matrix.name }}"
          mkdir "$dir"
          cp "target/${{ matrix.target }}/release/yeyo" README.md LICENSE-MIT LICENSE-APACHE "$dir/"
          tar -czf "$dir.tar.gz" "$dir"

      - name: Pack (Windows)
        if: runner.os == 'Windows'
        shell: pwsh
        run: |
          $dir = "yeyo-${{ matrix.name }}"
          New-Item -ItemType Directory $dir | Out-Null
          Copy-Item "target/${{ matrix.target }}/release/yeyo.exe", README.md, LICENSE-MIT, LICENSE-APACHE $dir
          Compress-Archive -Path $dir -DestinationPath "$dir.zip"

      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: ${{ matrix.name }}
          path: |
            yeyo-*.tar.gz
            yeyo-*.zip
          if-no-files-found: error
```

Every archive holds one folder named after itself, so unpacking two of them
side by side never mixes their files:

```text
yeyo-linux-amd64.tar.gz
└── yeyo-linux-amd64/
    ├── yeyo
    ├── README.md
    ├── LICENSE-MIT
    └── LICENSE-APACHE
```

Linux and macOS get `.tar.gz`, which keeps the binary's executable
permission; Windows gets `.zip`, which every Windows version opens without
extra tools. The licences go in every archive because both licences require
their text to travel with copies of the program.

**Artifacts** are files a job saves before its runner is deleted.
`actions/upload-artifact` stores the archives under the job's name, where
anyone can download them from the run's page, so a pull request's build
can be tried before it's merged. The `release` job collects them from there
(chapter 28). `if-no-files-found: error` fails the step if no archive was
made; the default is only a warning, and a warning would let a broken pack
step pass.

## Pinning what CI runs

Every excerpt in this chapter names its actions by a 40-character commit
and its images by a `sha256:` digest, instead of by a version name. Pull
request #11 made that change, for every outside piece the workflows run.
This section explains why.

### The problem

`actions/checkout@v4` and `rust:1-alpine` are names. Their owners can point
them at different code at any time, and the next run uses whatever they
point at. For most jobs a bad version means a failed build. For the
`release` job it's worse: that job has `contents: write`, and it packs the
archives users install. Whoever controls an action or image it runs
controls what ends up in a release, before `SHA256SUMS` is written, so the
checksums would match the tampered files.

### Actions by commit

A commit hash can't be moved: it's computed from the content. So each
`uses:` names the full 40-character commit, with the version it had when
pinned as a comment for the reader:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L134-L151"><code>.github/workflows/release.yml</code></a></p>

```yaml
  release:
    if: github.ref_type == 'tag'
    needs: build
    runs-on: ubuntu-24.04
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
…
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
```

### Images by digest

A container image's **digest** is the SHA-256 of its manifest, the file
that lists its layers. Docker accepts it after the name; the tag in front
is then ignored and kept only for the reader:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/.github/workflows/release.yml#L44-L46"><code>.github/workflows/release.yml</code></a></p>

```yaml
          docker run --rm -v "$PWD":/src -w /src \
            -e PKG_CONFIG_ALL_STATIC=1 \
            rust:1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 sh -c '
```

`rust:1-alpine` is published for several CPUs. This digest is the image
**index**, the list of one image per CPU, so the same line still gives the
`linux-amd64` job an x86-64 image and the `linux-arm64` job an ARM one.
The installer tests' `alpine:3` container is pinned the same way.

### Downloads by checksum

A file fetched with `curl` gets the check the Npcap SDK already had: a
SHA-256 written into the workflow, compared before the file is used.
Chapter 30 shows it for mdBook.

### The cost

Nothing updates by itself any more. The release builds keep the Rust
version inside the pinned image until someone changes the digest, while
`lint` still installs the newest stable Rust, so the two can drift apart.
Each pin is bumped by hand, in a pull request, where the checks run on the
new version before anything is released with it.

## Required checks

A check that fails but doesn't block anything is advice. What turns these
jobs into a gate is a **ruleset** on the repository: rules GitHub enforces
on certain branches, here on `master`. yeyo's has five rules:

| Rule                        | Effect                                                          |
|-----------------------------|-----------------------------------------------------------------|
| Restrict deletions          | `master` can't be deleted                                       |
| Block force pushes          | `master`'s history can't be rewritten                           |
| Require a pull request      | every change arrives through a PR; nobody pushes to `master` directly |
| Require linear history      | no merge commits on `master`; a PR lands as one squashed commit (chapter 31) |
| Require status checks       | these six jobs must pass before a PR can merge                  |

The six required checks:

```text
lint
build (linux-amd64)
build (linux-arm64)
build (macos)
build (windows-amd64)
build (windows-arm64)
```

A required check is matched **by its name**, and each `build` name comes
from `name: build (${{ matrix.name }})`. That has a consequence: renaming a
matrix entry renames its check. When pull request #6 replaced `macos-amd64`
and `macos-arm64` with `macos`, the ruleset had to change with it: left
alone, it would have kept waiting for two names no job would ever report
again, and no PR could have merged. The same is true of
the lint job: GitHub only offers a check name in the ruleset after a job has
reported it once, so `lint` was added to the list after its first run, on
its own pull request.

`installer.yml` and `docs.yml` aren't required. They only run when certain
files change, and a required check that never runs would block every
unrelated PR, waiting forever for a result.

## What to take away

- CI runs the checks on every pull request, so nobody has to remember to
  run them, and builds every platform so a broken build shows up the day
  it's made.
- Linux binaries link musl and libpcap statically on Alpine, so one binary
  runs on any distribution. `file` checks that it really is static.
- macOS builds both architectures in one job (scarce runners), and
  `lipo -archs` checks each binary is the one it claims to be.
- Windows links the C runtime statically (`+crt-static`) so `yeyo.exe`
  needs no `VCRUNTIME140.dll`, and checks the imports to prove it.
- Everything CI runs is pinned: actions by commit, images by digest,
  downloads by checksum. A required check is matched by name, so renaming
  a job means updating the ruleset.

## Try it

1. Split `aarch64-pc-windows-msvc` into its parts and say what each means.
2. With `fail-fast: true` (the default), the Windows ARM64 build fails. What
   happens to the Linux builds, and why is that the wrong trade here?
3. Why is yeyo's Linux binary built for `musl` on Alpine instead of the usual
   `gnu` target?
4. What did `target-feature=+crt-static` fix, and on which machine did the
   problem show up?
5. Why is `actions/checkout@v4` riskier in the `release` job than in `lint`?
6. A change makes a Windows-only build fail. Can it be merged?

<details>
<summary>Answers</summary>

1. `aarch64`: 64-bit ARM CPU. `pc`: vendor. `windows`: operating system.
   `msvc`: Microsoft's toolchain and C runtime.
2. GitHub cancels the others, so you don't learn whether the problem is
   Windows-only. `fail-fast: false` lets every entry finish.
3. A static musl binary loads no shared libraries, so it runs on any Linux
   distribution. glibc links statically badly; Alpine ships static libpcap.
4. v0.1.0 needed `VCRUNTIME140.dll`. On a Windows on ARM machine only the x64
   DLL was present, so the ARM64 binary failed with `0xc000007b`. Linking the
   C runtime into `yeyo.exe` removed the dependency.
5. `release` has `contents: write` and packs what users install. Whoever can
   move the `v4` tag controls the archives, before `SHA256SUMS` is written.
   Pinning by commit hash closes that.
6. No. The Windows builds are required status checks in the ruleset.

</details>

<div class="next">

Next: [Releasing](releasing.md), how a version tag turns the six archives
into a published GitHub Release.

</div>
