# Contributing to yeyo

Thanks for taking a look. yeyo is small and readable by design, which makes it a
good place to poke at Rust and packet internals.

## Dev setup

```bash
# prerequisites: Rust via https://rustup.rs, plus libpcap
xcode-select --install              # macOS (libpcap ships with the system)
sudo apt install libpcap-dev        # Debian/Ubuntu

git clone https://github.com/dem0nk/yeyo.git
cd yeyo
cargo build
```

Run the checks before pushing; all of them must pass:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test
```

CI runs the same checks on every pull request (`cargo fmt --all --check` in
place of `cargo fmt --all`), so running them first saves a round trip.

The tests need no network access or root: they build packets from bytes and
read small `.pcap` files written to a temp directory.

## Conventions

These keep the codebase consistent. The
[Architecture](https://dem0nk.github.io/yeyo/architecture.html) page explains
the reasons and maps the modules.

- **Return `Result`, don't crash.** No `unwrap()`, `panic!` or
  `std::process::exit()` outside tests. Malformed packets and bad filters are
  errors to return, not reasons to stop.
- **No `unsafe`, no pointer casts.** Parse `&[u8]` with length checks before
  every index.
- **One concern per module.** Capture code stays in `capture/`, rendering in
  `render/`, and so on. Don't reach across stages.
- **Bound the work.** Anything driven by packet contents (header counts, loops,
  buffers) gets a named limit.
- **Clean untrusted text.** Anything from the network goes through
  `printable()` in `src/render/text.rs` before it is drawn.
- **Comments explain why, sparingly.** Name magic numbers as constants instead
  of commenting them.

## Tests

- Tests live in `tests/`, one folder per module (`tests/packet/`,
  `tests/filter/`, …), with one file per source file. Shared byte-building
  helpers are in `tests/common/mod.rs`.
- Name tests `test_<what>_<variant>_<ok|err>` and return
  `Result<(), Box<dyn std::error::Error>>`.
- Try to break the code: boundaries (one byte short, exactly the limit),
  hostile input, and every error path. Packet parsing also has `proptest`
  checks in `tests/packet/fuzz.rs`.
- Run one module's tests with `cargo test --test packet`, or one file with
  `cargo test --test packet ipv4::`.

## Where things go

| You want to…                        | Work in…                                         |
|-------------------------------------|--------------------------------------------------|
| Support a new link/network/transport header | `src/packet/` (+ a `Layer` in `src/error.rs`) |
| Parse a new application protocol    | `src/dissect/`                                   |
| Add a filter field or operator      | `src/filter/` (`parser.rs` `FIELDS`, `eval.rs`)  |
| Change the live view or plain lines | `src/render/`                                    |
| Change the built-in keywords or their limits | `src/render/keywords.rs` |
| Change CLI flags / wiring           | `src/main.rs`                                    |

## Adding a feature: rough flow

1. Open an issue describing it (especially new protocols or fields).
2. Keep the change inside the right module.
3. Add tests with sample byte buffers. Packet parsing is very testable: feed
   bytes, assert the parsed struct or the error.
4. If it's user-facing, update the docs in `docs/src/` and the `--help` text
   in `src/main.rs`.
5. Run `cargo fmt`, clippy and `cargo test`, then open a PR.

## How a change gets in

`master` is protected: nobody pushes to it directly, and every change arrives
through a pull request.

1. Fork the repo on GitHub and clone your fork.
2. Create a branch for your change (`git switch -c fix/short-name`), commit,
   and push it to your fork.
3. Open a pull request against `dem0nk/yeyo`'s `master`. The `lint` job
   (formatting, clippy and docs) and the five release builds run on it as
   checks, and all must pass.
4. The maintainer reviews it and squash-merges it, so it lands as one commit.

Don't change the `version` in `Cargo.toml` or push tags in a PR; releases
are cut separately by the maintainer, as described below.

## Documentation

The user documentation is an [mdBook](https://rust-lang.github.io/mdBook/)
in `docs/`, published to <https://dem0nk.github.io/yeyo/> on every merge that
touches it. Preview it locally:

```bash
cargo install mdbook --version 0.5.4
mdbook serve docs --open
```

The teaching book, *Building yeyo*, is a second mdBook in `book/`, published
under <https://dem0nk.github.io/yeyo/book/>. Its code excerpts are quoted from
the release tag they link to, so a change to the code doesn't need a book
change. Preview it with `mdbook serve book --open`.

Pages are grouped by what the reader wants: *Getting started* teaches,
*User guide* explains a task, *Reference* lists facts, *Troubleshooting*
starts from an error message. Put new material in the group that fits.

Public Rust items also need `///` docs; check them with
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.

## Commit / PR style

- [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`,
  `fix:`, `test:`, `docs:`, `refactor:`), one logical change each.
- Reference the issue number in the PR description.
- Note any new dependency and why it's needed; yeyo keeps its dependency list
  lean.

## Releasing

*This section is for the maintainer: publishing a release needs push access
to the repository, which contributors don't have.*

`master` only collects finished work; merging a PR doesn't publish anything.
A release is made on purpose, from a tag:

1. Open a PR that bumps `version` in `Cargo.toml` (e.g. `0.1.0` → `0.2.0`)
   and merge it once the checks pass.
2. Tag that commit on `master` and push the tag:

   ```bash
   git switch master && git pull
   git tag v0.2.0
   git push origin v0.2.0
   ```

3. The `release` workflow builds the six archives and publishes them, with a
   `SHA256SUMS` file, as GitHub Release `v0.2.0`.

The tag must match `Cargo.toml` (`v0.2.0` ↔ `0.2.0`); otherwise the release
job stops before publishing. Every PR runs the same six builds as checks, so a
tagged commit has already been built once.

The install scripts, `install.sh` and `install.ps1` at the repo root, always
fetch a published release, so they need no change for a new version. The
`installer` workflow lints them and runs them on Linux (glibc and Alpine),
macOS and Windows whenever they change; test a script change there before
merging, since `master`'s copy is what users run.

The Linux binaries are built in an Alpine container against musl and a static
libpcap, so they run on any distribution. Windows is built against the Npcap
SDK but not tested in CI: Npcap's free installer has no silent mode, so the
runner can't install the `wpcap.dll` that yeyo needs to start.
