# Releasing

Every pull request builds all six archives, and none of them is published.
A merge into `master` doesn't publish anything either. A release is a
separate, deliberate step: choose a version number, put it in `Cargo.toml`,
tag that commit, and push the tag. The tag starts the `release` job, which
collects the six archives, checks them, writes a checksum file and publishes
everything as a GitHub Release.

A release is the one step in this book that can't be taken back: once people
have downloaded a version, it exists. So the process is built to make the
mistakes impossible rather than unlikely: a tag that doesn't match the code,
an archive changed in transit, a version number that lies about what
changed.

This chapter covers choosing the number, the steps that make a release, and
the `release` job line by line.

## Choosing the version number

Chapter 3 introduced SemVer (Semantic Versioning): a version is
`MAJOR.MINOR.PATCH`, and which part changes tells users what kind of change
it is.

| Part  | Goes up when                                   | Tells a user                              |
|-------|------------------------------------------------|-------------------------------------------|
| MAJOR | something that worked stops working            | read the notes before upgrading           |
| MINOR | something new is added; nothing old breaks     | safe to upgrade, and there's something new |
| PATCH | a bug is fixed; nothing is added               | safe to upgrade                           |

"Something that worked" means the **public interface**: whatever other
people rely on. yeyo has two:

- **The command line:** flags, their meanings, exit codes, and the plain-line
  output format that scripts read with `grep` or `awk`.
- **The library API:** every public item in the `yeyo` crate, which another
  Rust program could use.

### Before 1.0

A version starting with `0.` means the interface is not yet promised to be
stable. SemVer says anything may change in `0.x`. Cargo, Rust's package
manager, gives it a more useful meaning by moving every part one place to the
left:

```text
              1.0 and later              0.x
         ┌───────────────────────┐ ┌───────────────────────┐
breaking │ MAJOR   1.4.2 → 2.0.0 │ │ MINOR   0.2.1 → 0.3.0 │
addition │ MINOR   1.4.2 → 1.5.0 │ │ PATCH   0.2.1 → 0.2.2 │
fix      │ PATCH   1.4.2 → 1.4.3 │ │ PATCH   0.2.1 → 0.2.2 │
         └───────────────────────┘ └───────────────────────┘
```

So for Cargo, `0.2.1` and `0.2.5` are compatible (a project asking for
`"0.2.1"` will accept `0.2.5`), but `0.2.1` and `0.3.0` are not. yeyo
follows this. In its `0.x` life, a minor bump marks something notable for
users, and a patch is a fix that is safe to pick up.

### yeyo's releases

| Version  | What changed                                                         | Kind of bump | Why                                         |
|----------|----------------------------------------------------------------------|--------------|---------------------------------------------|
| `v0.1.0` | the first release: six archives                                      | —            | the first published version                 |
| `v0.1.1` | starts on Windows on ARM (chapter 27); picks a real network card on Windows instead of a "WAN Miniport" adapter (chapter 5) | patch | two bugs fixed; no flag, output or API changed |
| `v0.2.0` | `-k` and `-K` keywords, the `w` keyword list, install scripts       | minor        | new features users can see                  |
| `v0.2.1` | percent-encoded secret keys are now highlighted (chapter 24); new public function `dissect::urldecode` | patch | a fix; the new function is an addition, which Cargo's `0.x` rule allows in a patch |
| (none)   | the `lint` workflow (chapter 27)                                     | no release   | no file that goes into the archives changed |

The last row matters as much as the others. A version number describes the
thing users download. The lint job changed how yeyo is checked, not what it
is, so publishing a new version would have given users six archives
identical to the last six, under a new name.

## The steps

```text
1. a branch with the change, and a pull request          (chapter 31)
        │  all six checks pass
        ▼
2. version bump: Cargo.toml  version = "0.2.1"           (in the same PR,
        │                    + Cargo.lock                 or a PR of its own)
        ▼
3. squash merge into master
        │
        ▼
4. git tag v0.2.1      on that commit of master
   git push origin v0.2.1
        │
        ▼
5. release.yml runs for the tag:
     build (×5)  →  release  →  GitHub Release "yeyo v0.2.1"
```

**Step 2** changes two files. `Cargo.toml`'s `version` is the one source of
the version number: `clap` reads it at compile time for `yeyo -V`, and the
release job reads it to check the tag. `Cargo.lock` records yeyo's own
version too, so `cargo build` updates it, and since CI builds with
`--locked`, a bump that forgot `Cargo.lock` would fail every build. v0.1.1's
bump was a PR of its own, "chore: release v0.1.1"; v0.2.0 and v0.2.1 put the
bump in the same PR as the change. Either works. What matters is that the
commit the tag points at has the right version.

**Step 4** creates a **tag**, a name for one commit that, unlike a branch,
never moves. `git tag v0.2.1` names the commit currently checked out;
`git push origin v0.2.1` sends it to GitHub. Tags aren't pushed with
`git push` alone, so this second command is what starts the release:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/.github/workflows/release.yml#L3-L5"><code>.github/workflows/release.yml</code></a></p>

```yaml
on:
  push:
    tags: ["v*"]
```

`tags: ["v*"]` means a push of any tag whose name starts with `v`. The tag
also becomes a permanent address for the code: every source link in this
book points into `blob/v0.4.0/…`, which shows the same file forever.

The `build` job runs again for the tag, even though it already passed on the
pull request. That's deliberate: the archives that get published are built
from exactly the tagged commit, after the merge, not from the PR branch
before it.

## The `release` job

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/.github/workflows/release.yml#L134-L149"><code>.github/workflows/release.yml</code></a></p>

```yaml
  release:
    if: github.ref_type == 'tag'
    needs: build
    runs-on: ubuntu-24.04
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0

      - name: Check the tag matches Cargo.toml
        run: |
          version=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
          if [ "$GITHUB_REF_NAME" != "v$version" ]; then
            echo "tag $GITHUB_REF_NAME does not match Cargo.toml version $version"
            exit 1
          fi
```

### When it runs

Two lines decide whether the job runs at all:

- **`needs: build`** makes it wait for every entry of the `build` matrix,
  and run only if all five passed. Without it, the job would start at once,
  in parallel with the builds, and find nothing to publish. With it, a
  release is all six archives or nothing: a failed Windows build stops the
  release instead of publishing five archives.
- **`if: github.ref_type == 'tag'`** skips it unless the workflow was started
  by a tag. On a pull request, the `build` jobs run and the `release` job
  shows as skipped.

### What it may do

`permissions: contents: write` overrides the workflow's `contents: read`,
for this job only. Creating a release and uploading files to it is a write
to the repository, so this job needs it. The five build jobs, which run
code from pull requests, never get write access; only this job does, and
it only runs for a tag, which only the maintainer can push.

### Trace: checking the tag

A tag and `Cargo.toml` can disagree, for example after tagging the commit
before the bump instead of after it. Then `yeyo -V` inside the archives
would report a different version than the release's name. The first step
stops that:

```text
Cargo.toml line 3:          version = "0.2.1"

grep -m1 '^version' Cargo.toml       first line starting with "version"
    → version = "0.2.1"
cut -d'"' -f2                        split on ", take the 2nd field
    →  field 1: version =     field 2: 0.2.1     field 3: (empty)
    → 0.2.1
version=0.2.1

$GITHUB_REF_NAME                     the tag's name, set by GitHub
    → v0.2.1
[ "v0.2.1" != "v0.2.1" ]             false: the step passes
```

`-m1` stops at the first match, so a `version` key in some later section
can't confuse it; `[package]` comes first in yeyo's `Cargo.toml`. Had the tag
been `v0.2.2`, the test would be true, the step would print `tag v0.2.2 does
not match Cargo.toml version 0.2.1` and `exit 1`, and nothing would be
published. The fix is to delete the wrong tag and tag the right commit.

### Collecting the archives

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/.github/workflows/release.yml#L151-L167"><code>.github/workflows/release.yml</code></a></p>

```yaml
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          path: dist
          merge-multiple: true

      - name: Create the release
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          cd dist
          shopt -s nullglob
          archives=(yeyo-*.tar.gz yeyo-*.zip)
          if [ "${#archives[@]}" -ne 6 ]; then
            echo "expected 6 archives, found ${#archives[@]}: ${archives[*]}"
            exit 1
          fi
          sha256sum "${archives[@]}" > SHA256SUMS
```

The `release` job runs on a fresh machine, so the archives the builds made
aren't there. `download-artifact` fetches every artifact this run uploaded.
By default it would put each in its own folder (`dist/linux-amd64/…`);
`merge-multiple: true` puts all the files directly into `dist/`.

Then the step counts them. This check exists because the first release got
it wrong. In v0.1.0 the upload line named only `yeyo-*.tar.gz`, so the two
Windows zips were built, packed, and left out of the release; they were
added afterwards, and pull request #2 changed the job to collect both kinds
and to refuse anything but exactly six.

The counting uses a **bash array**, a variable holding a list:

```text
archives=(yeyo-*.tar.gz yeyo-*.zip)
    the shell expands each pattern to the matching file names
    → archives = [yeyo-linux-amd64.tar.gz, yeyo-linux-arm64.tar.gz,
                  yeyo-macos-amd64.tar.gz, yeyo-macos-arm64.tar.gz,
                  yeyo-windows-amd64.zip,  yeyo-windows-arm64.zip]
${#archives[@]}     the number of elements    → 6
${archives[*]}      all elements, as one string (for the message)
"${archives[@]}"    all elements, each as its own argument
```

`shopt -s nullglob` is there for the failure case. Normally, a pattern that
matches no file is left as it is. If both Windows builds had produced
nothing, `yeyo-*.zip` would stay in the array as the literal text
`yeyo-*.zip`, the array would hold five real names plus one fake, and the
count would say 6. `nullglob` makes a pattern with no matches expand to
nothing, so the count is the real 4, and the step fails with the list of
what it found.

### `SHA256SUMS`

`sha256sum` computes the SHA-256 hash of each file (chapter 27 explained
SHA-256) and prints one line per file. Here is the real `SHA256SUMS` from
v0.2.1:

```text
aaf325b1cd73a538e7667046b98b58f250e89651889288a0c32d0f3646c30466  yeyo-linux-amd64.tar.gz
6d37fdf79a19f42703da70150ebc8227d33c809a4a3de9ed738fb87b8296e14c  yeyo-linux-arm64.tar.gz
98a46c99e68f278dac8fef4db6ca484991ab01661af77f7a72008a6c98d0e36f  yeyo-macos-amd64.tar.gz
79a195e5e4b229a9a9f68b4cac542fafcefbb109c07ae8e7f6509ef9e68f7b8f  yeyo-macos-arm64.tar.gz
96d3cb57ae638ca5840f4e6ff214a5cd42d2a223ff6b60d9846fa66c62149e79  yeyo-windows-amd64.zip
7f777637cf8efdd1536b725a20939520cb66aeb8efeaf68cf675eca48bfebece  yeyo-windows-arm64.zip
```

Anyone who downloads an archive can hash their copy and compare. A match
proves the file arrived exactly as the release job made it: not cut short by
a broken download, not altered on the way. `sha256sum -c SHA256SUMS
--ignore-missing` does the comparison for every listed file that is present
and skips the others, so a user who downloaded one archive checks just that
one. The install scripts in the next chapter do this automatically, before
they install anything.

A checksum published next to the files it checks proves the download
matches the release. It can't prove the release itself is genuine: someone
able to replace the archives on GitHub could replace `SHA256SUMS` too. That
protection would need a signature made with a key kept outside GitHub,
which yeyo doesn't have yet.

### The release notes

The rest of the step writes the release notes into a file, then publishes:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/.github/workflows/release.yml#L168-L184"><code>.github/workflows/release.yml</code></a></p>

```yaml
          cat > notes.md <<'EOF'
          ## Install

          **Linux and macOS:**

          ```bash
          curl -fsSL https://raw.githubusercontent.com/dem0nk/yeyo/master/install.sh | sh
          ```

          **Windows** (PowerShell; install [Npcap](https://npcap.com/#download) first,
          keeping "WinPcap API-compatible Mode" ticked):

          ```powershell
          irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
          ```

          Already installed? Run the same command to update.
```

`cat > notes.md <<'EOF'` is a **here-document**: the lines that follow, up to
a line that is just `EOF`, become the input to `cat`, which writes them to
`notes.md`. The quotes around `'EOF'` turn off the shell's expansions inside
it, so the backticks and any `$` in the Markdown stay as written instead of
being run as commands or replaced by variables.

The lines are indented in the workflow file but not in `notes.md`. YAML
removes a `run: |` block's common indentation before the shell sees the
script, so the shell gets `## Install` at the start of a line, and the
closing `EOF` alone on its line, as a here-document needs.

The notes continue with a table of which archive fits which machine, the
manual install commands, the macOS quarantine note and how to verify a
download (lines 186 to 211 of the workflow). They're written once, in the
workflow, so every release gets the same complete instructions without
anyone writing them.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/.github/workflows/release.yml#L212-L216"><code>.github/workflows/release.yml</code></a></p>

```yaml
          EOF
          gh release create "$GITHUB_REF_NAME" \
            --title "yeyo $GITHUB_REF_NAME" \
            --notes-file notes.md \
            "${archives[@]}" SHA256SUMS
```

`gh` is GitHub's command-line tool, already installed on every runner.
`gh release create v0.2.1` creates a release attached to the existing tag,
with a title, the notes, and seven files: the six archives and
`SHA256SUMS`. It authenticates with `GH_TOKEN`, which the step's `env:` set
to `github.token`, the job's own token, the one `contents: write` allows to
do this.

### The result

The v0.2.1 run's last line of output is the release's address,
`https://github.com/dem0nk/yeyo/releases/tag/v0.2.1`, and the release
holds:

| File                         | Size     |
|------------------------------|----------|
| `SHA256SUMS`                 | 538 B    |
| `yeyo-linux-amd64.tar.gz`    | 1.1 MiB  |
| `yeyo-linux-arm64.tar.gz`    | 1.0 MiB  |
| `yeyo-macos-amd64.tar.gz`    | 867 KiB  |
| `yeyo-macos-arm64.tar.gz`    | 812 KiB  |
| `yeyo-windows-amd64.zip`     | 744 KiB  |
| `yeyo-windows-arm64.zip`     | 687 KiB  |

The Linux archives are the largest because they're the only ones that carry
their C library and libpcap inside the binary.

GitHub marks the newest release as **Latest**, and gives it a fixed address,
`releases/latest/download/<file>`, that always serves that file from the
newest release. The install scripts use that address, so they never need
updating for a new version.

## What to take away

- The version number is a message to users: MAJOR for breaking changes,
  MINOR for features, PATCH for fixes, and no release at all when nothing
  users download changed.
- A release is a pushed tag. The `release` job refuses a tag that doesn't
  match `Cargo.toml`.
- `SHA256SUMS` proves a download arrived intact. It doesn't prove who made
  it, because whoever could replace the archives could replace it too.
- `releases/latest/download/<file>` always points at the newest release,
  which is why the install scripts never need editing.

## Try it

1. yeyo is at `0.2.1`. Which version comes next for: a new `-T` flag; a fix
   to how ICMP names print; renaming the public `Filter::text` method?
2. A change only edits `.github/workflows/lint.yml`. Should it get a release?
3. You tag `v0.2.2` on the commit *before* the version bump. What happens?
4. You bump `Cargo.toml` but forget `Cargo.lock`. Where does that fail?
5. Why does the `build` job run again for the tag, even though it passed on
   the pull request?
6. `SHA256SUMS` matches your download. What does that prove, and what
   doesn't it?

<details>
<summary>Answers</summary>

1. `-T` is a new feature: `0.3.0` by yeyo's habit, though Cargo's rule
   would also allow `0.2.2`. The ICMP fix: `0.2.2`. Renaming a public method
   breaks the API: `0.3.0`.
2. No. Nothing in the archives changes, so a release would publish six
   identical archives under a new name.
3. The tag check sees `Cargo.toml` still says `0.2.1`, prints the mismatch,
   exits 1, and nothing is published. Delete the tag and tag the right
   commit.
4. In CI: every build runs with `--locked`, which fails rather than updating
   the lockfile.
5. The published archives must come from exactly the tagged commit on
   `master`, after the merge, not from the PR branch.
6. That the file arrived exactly as the release job made it. Not that the
   release itself is genuine: whoever could replace the archives could
   replace `SHA256SUMS` too.

</details>

<div class="next">

Next: [Installers](installers.md), the two scripts that download, verify and
install a release with one command.

</div>
