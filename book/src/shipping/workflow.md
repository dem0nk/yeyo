# The workflow

The last five chapters described machinery: checks, builds, releases,
installers, documentation. This one describes how a person uses it: the path
a change takes from an idea to something users install, and the rules that
keep `master` releasable at every moment along the way. It ends with a look
back over the whole book.

Git workflows can be argued about endlessly. This one has a single rule
(`master` always works) and every habit in the chapter follows from it:
branches, required checks, squash merges, and commit messages that say what
kind of change they are.

## GitHub flow

yeyo uses **GitHub flow**, the simplest branching model in common use. It
has one long-lived branch, `master`, and one rule: `master` always works.
Everything else happens on short-lived branches.

```text
master ──●──────────────────●──────────────────────●───────────▶
          \                 ▲ squash merge          ▲
           \                │ (one commit)          │
            ●──●──●──●──●───┘                       │
            feat/installer-and-docs                 │
                 PR #5: checks ✓                    │
                                                    │
                                ●───────────────────┘
                                ci/lint   PR #8: checks ✓
```

Each change follows the same steps:

1. **Branch.** `git switch -c fix/encoded-secret-keys` from an up-to-date
   `master`. The branch name says the kind of change and its subject.
2. **Commit** on the branch, as often as is useful. These commits are a
   working record and don't need to be tidy.
3. **Push** the branch and **open a pull request** against `master`.
4. **Checks run**: `lint` and the five builds (chapter 27), plus the
   installer tests if a script changed.
5. **Review.** The diff is read, on GitHub, as a whole.
6. **Squash merge** once every required check passes, and delete the branch.
7. **Release**, separately and only when wanted (chapter 28).

Every change to `master` since the first release arrived this way:

| PR  | Branch                     | Merged as                                                       |
|-----|----------------------------|-----------------------------------------------------------------|
| #1  | `feat/release`             | Release builds for Linux, macOS and Windows                     |
| #2  | `fix/release-zips`         | fix: attach Windows zips to releases and require all six archives |
| #3  | `fix/windows`              | fix: run on Windows on ARM and skip WAN Miniport adapters by default |
| #4  | `release/v0.1.1`           | chore: release v0.1.1                                           |
| #5  | `feat/installer-and-docs`  | feat/installer and docs                                         |
| #6  | `ci/one-macos-job`         | ci: build both macOS archives in one job                        |
| #7  | `fix/encoded-secret-keys`  | fix: catch percent-encoded secret keys in form and query highlighting |
| #8  | `ci/lint`                  | ci: add a lint job for formatting, clippy and docs              |
| #9  | `docs/teaching-book`       | Docs: add the teaching book "Building yeyo"                     |
| #10 | `docs/link-book`           | docs: link the Building yeyo book from the README and docs      |
| #11 | `ci/pin-supply-chain`      | ci: pin actions and images by digest and verify mdBook's checksum |
| #12 | `docs/logo`                | docs: add the yeyo logo to the README, docs favicons and social preview |

The commits before #1, the whole pipeline of Parts II to VI, were made
directly on `master`, before anyone else could use yeyo and before the
ruleset existed. From the first release on, a broken `master` would matter
to someone other than its author.

### Why `master` is protected

Chapter 27 listed the ruleset. Each rule closes off one way to break
`master`:

| Without the rule                        | What could go wrong                                         |
|-----------------------------------------|-------------------------------------------------------------|
| direct pushes allowed                   | a commit lands that no check ever ran on                    |
| status checks not required              | a PR merges with a red build because someone was in a hurry |
| force pushes allowed                    | published history is rewritten; tags and links point at commits that no longer exist on the branch |
| deletion allowed                        | one wrong command removes the branch                        |

The rules apply to the maintainer too. The ruleset does let the
repository's administrators bypass it when merging a pull request, for
emergencies such as a required check whose name has changed (chapter 27),
but not for pushing to `master` directly. That isn't distrust: the mistakes
the rules prevent are the ones people make when they're sure they aren't
making one.

And `master` matters more than its role as a branch suggests: the install
scripts are downloaded from `master` (chapter 29), and the documentation
site is built from it (chapter 30). A broken `install.sh` on `master` breaks
every new install at once, with no release involved.

### Why squash

A branch's commits record how the work went, in whatever steps were
convenient at the time, and often with "fix typo" and "undo that" among
them. A **squash merge** combines all of a branch's commits into one new
commit on `master`. When the branch has one commit, its message is used;
with several, the pull request's title becomes the message, and the branch's
commit messages are kept in its body.

```text
branch feat/installer-and-docs (PR #5):       master after squash merge:
  feat: highlight keywords anywhere, add        17387b0  feat/installer and
        -k/-K and a scrollable keyword list              docs (#5)
  docs: restructure the docs and README, …
  feat: add install scripts for Linux, macOS
        and Windows with update and uninstall
  chore: release v0.2.0
  docs: review all pages for keywords and
        the installer, update release notes
```

The result, together with the ruleset's "require linear history" rule:

- **`master` reads as a list of changes.** `git log --oneline` on `master`
  is the project's history at the level people care about: one line per
  change, each with its PR number to find the discussion.
- **Every commit on `master` passed CI.** The squashed commit has exactly the
  content the checks ran on. Intermediate branch commits, which may never
  have built, never reach `master`.
- **Undoing a change is one command.** `git revert 17387b0` would remove the
  whole of v0.2.0's work, because it's one commit.

The trade-off is that the branch's detailed history isn't on `master` as
separate commits. It isn't lost: the commit's body lists them, and the pull
request keeps every one, linked from the `(#5)` in the message.

### Keeping a long branch up to date

Most branches live for an hour or a day. This book's branch lived for weeks,
while fixes and the lint job were merged into `master`. Then the two
branches have **diverged**: each has commits the other lacks.

```text
          c813823 ── 9d3c51e ── 8df2e55          docs/teaching-book
         /
──── 80bab99 ── 3be6e4d                           master
```

`git pull origin master` on the book branch then needs to know how to
combine them, and asks. There are two answers:

- **Merge** (`git pull --no-rebase origin master`): add one commit with two
  parents, the tips of both branches. The branch's own commits stay exactly
  as they were.
- **Rebase** (`git pull --rebase origin master`): copy the branch's commits
  onto the tip of `master`, as if the branch had started there. History is
  a straight line, but every copied commit gets a new ID, so anyone who
  already had the old ones now has commits that exist nowhere else.

On a branch that will be squash-merged, the choice doesn't show on
`master` at all, so the safer one, merge, is the better default: it never
rewrites a commit that may already be pushed.

## Conventional Commits

Most of the messages above follow **Conventional Commits**, a convention for
the first line of a commit message:

```text
fix: catch percent-encoded secret keys in form and query highlighting (#7)
│    │                                                                │
│    └─ what changed, in the imperative ("catch", not "caught")       └─ added by
└─ type: what kind of change                                             GitHub
```

The types yeyo uses:

| Type       | Means                                         | Example from yeyo's history                             |
|------------|-----------------------------------------------|---------------------------------------------------------|
| `feat`     | a new feature users can see                   | `feat: add a -Y display filter with fields from packet and dissect` |
| `fix`      | a bug fix                                     | `fix: show packets cut by a small snaplen instead of reporting them as bad` |
| `test`     | tests only                                    | `test: group integration tests into one folder per module` |
| `docs`     | documentation only                            | `docs: document every public item and enforce missing_docs` |
| `ci`       | workflows only                                | `ci: build both macOS archives in one job`              |
| `style`    | how it looks, not what it does                | `style: soften the client and server stream colours`    |
| `chore`    | upkeep, such as a version bump                | `chore: release v0.1.1`                                 |
| `refactor` | restructured code, same behaviour             | (none yet)                                              |

The type is a promise about the change, and it lines up with chapter 28:
since the last release, any `feat` suggests a minor version, only `fix`es a
patch, and `ci`, `docs` or `test` alone no release at all. Reading the
types in `git log` since the last tag is most of the work of choosing a
version number.

Two of the twelve PR titles in the table above don't follow the convention:
`Release builds for Linux, macOS and Windows` and `feat/installer and docs`.
Both PRs had several commits, so GitHub used the pull request's title as
the message, and neither title had been written as a commit message; the
second is just the branch name, which GitHub offers as the default title.
The lesson is small and practical: the PR
title *is* the commit message, so it deserves the same care.

## Contributors and the maintainer

yeyo has one **maintainer**, who has write access to the repository, and
any number of possible **contributors**, who don't. `CONTRIBUTING.md` tells
a contributor what to do:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/3be6e4d/CONTRIBUTING.md#L87-L101"><code>CONTRIBUTING.md</code></a></p>

```markdown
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
```

A **fork** is a contributor's own copy of the repository on GitHub, which
they can push to. Their pull request goes from a branch in the fork to
`master` in the original. Everything else is the same flow the maintainer
uses.

The split of work follows from what each step needs:

| Step                                  | Who          | Why                                                     |
|---------------------------------------|--------------|---------------------------------------------------------|
| branch, code, tests, docs             | anyone       | needs only a fork                                       |
| run the checks                        | CI           | the same for everyone; nobody's machine is the reference |
| review and merge                      | maintainer   | decides what yeyo is                                    |
| choose the version, tag, release      | maintainer   | a version describes several merged changes together, and only the maintainer sees them all |

The rest of `CONTRIBUTING.md` is the material of chapter 26 in short form:
the conventions, the test layout, the four commands, where each kind of
change goes in `src/`, and the release steps from chapter 28, marked as the
maintainer's.

## What to take away

- One rule, `master` always works, and the rest follows from it: short
  branches, required checks, pull requests, squash merges.
- A squash merge puts one commit on `master` with exactly the content the
  checks ran on.
- Conventional Commits say what kind of change each commit is, which
  points straight at the next version number.
- Anyone can branch, code and test; the maintainer merges and chooses when
  to release.

## Try it

1. Write the Conventional Commits message for: a fix to the UDP payload
   length; a new `udp.length` filter field; pinning an action by commit.
2. Since the last tag, `git log` shows only `docs:`, `ci:` and `test:`
   commits. What release does that call for?
3. Your branch has five commits including "fix typo" and "undo that". What
   lands on `master` after a squash merge?
4. Your long-lived branch has diverged from `master`, and you've already
   pushed it. Merge or rebase to catch up, and why?
5. Why is a broken `install.sh` on `master` urgent even with no release
   planned?

<details>
<summary>Answers</summary>

1. `fix: trim the udp payload to the declared length`;
   `feat: add a udp.length display-filter field`;
   `ci: pin actions by commit`. (Any wording works if the type is right and
   the message is lowercase and imperative.)
2. None: nothing users download has changed.
3. One commit with the content the checks ran on, titled from the PR, with
   the five messages in its body.
4. Merge. It doesn't rewrite commits that are already pushed, and the
   squash merge hides the difference on `master` anyway.
5. The install scripts are downloaded from `master`, so every new install
   breaks immediately.

</details>

## The whole picture

Thirty-one chapters ago, this book started from a C program that printed
packets by casting pointers into a buffer it never measured. Here is what
replaced it, one packet at a time:

```text
 the network card copies a frame                                   Part I
          │
          ▼
 capture   libpcap on a worker thread, behind a BPF filter;       Part II
           frames cross a bounded channel; -w saves them
          │  Frame { bytes, time, wire length }
          ▼
 packet    bytes → Ethernet / VLAN / loopback → IPv4 / IPv6 →     Part III
           TCP / UDP / ICMP / ARP; every length checked,
           Truncated vs Malformed, never a panic
          │  Packet { link, network, transport, payload }
          ▼
 dissect   payload → HTTP request or response → form fields;     Part IV
           DNS names; TLS server names, joined across segments
          │
          ▼
 filter    -Y text → tokens → tree (32 levels at most) →          Part V
           true or false for this packet
          │
          ▼
 render    a terminal → the live view: modes, scrolling,          Part VI
           highlighted secrets, followed conversations;
           anything else → one clean line per packet
          │
          ▼
 a person reading it
```

And around it, what Part VII added:

```text
 591 tests, fmt, clippy, docs ──▶ CI on every pull request ──▶ squash merge
                                                                    │
     install.sh / install.ps1 ◀── GitHub Release ◀── tag v0.2.1 ◀──┘
              │                   six archives + SHA256SUMS
              ▼
      a verified yeyo on someone's machine, with --help, a user guide
      and this book to explain it
```

Every part of it follows from the same few ideas, applied at each stage in
turn: bytes from the network are hostile until checked; every failure is a
value with a message, not a crash; every loop driven by input has a limit;
every check that matters is automated; and every claim, in code, docs or
this book, is tied to something that can be verified.

That's what yeyo means by finished. The code at v0.2.1 is the state of it
when this book was written. The next change starts the same way all the
others did: a branch from `master`.
