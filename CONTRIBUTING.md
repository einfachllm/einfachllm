# Contributing

einfachllm has one maintainer and a deliberately narrow scope: sovereignty
enforcement, routing resilience, budgets and limits, compliance-grade audit.
That shapes what this project can take from you, and what it cannot.

## What is welcome

- **Bug reports** with a reproduction. The smallest set of steps that shows the
  problem; a curl command against a local `docker compose up` is ideal.
- **Security reports**, privately — never as a public issue. See
  [`SECURITY.md`](SECURITY.md).
- **Feature requests** that describe your situation.
- **Feature pull requests**, reviewed as time allows (see below).
- **Deployment and testing reports**: platforms and architectures you ran on,
  Postgres or Redis behaviour, Helm or Compose problems, provider wire-protocol
  quirks. This is the work a single maintainer genuinely cannot do alone, and it
  feeds the golden test suite.

## Feature pull requests

**Pull requests that add features, options, or new behaviour are accepted, and
reviewed as time allows — not right away.** Bug fixes and security fixes come
first in the review queue, so a feature PR may wait.

Every feature is a permanent maintenance cost, and deciding to carry that cost
is the maintainer's call. A feature that lands outside this project's scope is
still declined, and finding that out after the work is done wastes your time.
So open a
[feature request](https://github.com/einfachllm/einfachllm/issues/new/choose)
first, describe what you are trying to do, and say that you want to send a
patch; reference that issue in the PR title.

If you need it on a deadline, ask about sponsored development at
info@levchenko-it.com — that is the fastest route, and it pays for the
maintenance the project would otherwise owe.

## Bug fixes and invited patches

Bug-fix pull requests are accepted, and so is any patch the maintainer asked for
in an issue. Both start the same way:

1. Open an issue with the reproduction. Wait for the problem to be confirmed.
2. Say in that issue that you want to send a patch.
3. Send it, referencing the issue in the PR title: `Fix X when Y (#123)`.

A patch that skips steps 1 and 2 will probably be closed unread. That is not a
judgement of your work — it is the only way one person keeps a review queue
honest.

### Why the bar is high

A correct change here is more than correct code. Per [`AGENTS.md`](AGENTS.md) it
also needs a golden case and a re-recording of `golden_expected.json`,
registration in `routes::table()` with its `Access` class, coverage in
`route_access.rs`, foreign-tenant seed data so `tenant_scope.rs` has something to
find, a `LAYOUT` entry for any new `SettingsConfig` field, and a `Migration` that
works on both SQLite and Postgres. This gateway holds hashed API keys and
enforces data-residency rules, so an unreviewed patch is a security risk and not
only a quality risk. Expect your fix to be reviewed against all of it.

Some things are settled and will not be accepted:

- Runtime metadata in YAML. Providers, models, aliases and tenancy are
  database records; YAML only seeds an empty database.
- API keys in YAML. They live in Postgres, always hashed.
- Blocking I/O in the request path. Async everywhere; responses stream.
- Telemetry, phone-home, or any new mandatory cloud dependency.

## The loop

```bash
cd rust/dataplane
cargo build --release
cargo test
cargo clippy --release -- -D warnings
cargo fmt --check
```

Run all four (with `--locked`) before pushing, plus `npm run build` in
`frontend/` and a `helm lint` of the chart when you touch either.
`.github/workflows/ci.yml` runs the same gate hermetically on every pull request
— cargo fmt, clippy and test with `--locked`, the SPA's unit tests and
type-checked build, the Helm render matrix and `scripts/test-install.sh` — but CI
is a net, not a substitute: run the commands yourself.

Tests are hermetic: `cargo test` runs the crates' unit tests plus the golden
test (`dataplane/tests/golden.rs`), which starts the real binary on a fresh
SQLite file against an in-process fake upstream — never a live Postgres or a
real upstream. If your change alters a recorded response, re-record with
`GOLDEN_RECORD=1 cargo test --test golden` in the same commit.

## Pull requests

Branch off the latest `origin/main`, one branch per issue, named
`<prefix>/<short-kebab-summary>` with `feature/` or `bugfix/`.
End the PR title with the issue reference, e.g. `Fix X when Y (#123)`.

Keep the diff surgical: every changed line should trace to the issue. Drive-by
refactors, reformatting, and unrelated cleanups make review slower and get
asked out again.

Commit messages: subject under 72 characters, body explains *why*. Add a
`CHANGELOG.md` entry under `## [Unreleased]` for anything a user would notice.

### AI-assisted work

AI tools are fine to use, but you are responsible for every line you send.

- **Disclose it.** Name the tool in the PR description and say how much of the
  change it produced.
- **Review it yourself.** Do not submit code you have not read and cannot
  explain. If a reviewer asks how a line works and you cannot answer, the patch
  is closed.
- **No attribution.** Coding-agent identity does not belong in the history or in
  the pull request. Do not commit under an agent identity, with an agent
  co-author or session trailer, or with a generated branch name as the subject,
  and do not put an agent name, a session link or id, a pasted transcript or a
  "generated with …" footer in a PR title, description or review comment. Commit
  and write under your own name.
- **Nothing at scale.** Do not use automation to open large numbers of issues,
  pull requests or comments.

An undisclosed or unreviewed AI-generated patch is closed, and a repeat is not
reviewed again.

## Security

Do not open a public issue for a vulnerability. See [`SECURITY.md`](SECURITY.md).

## License

einfachllm ships under the [GNU Affero General Public License v3.0
only](LICENSE), and the maintainer also offers it under a commercial license.
Accepted contributions come in under the AGPL together with the
[Contributor License Agreement](CLA.md): you keep the copyright, and grant
the maintainer the right to license your contribution under the
commercial terms as well. Agree to the CLA once, in the description of your
first pull request, with the sentence given at the end of `CLA.md`. Bug
reports and issues are welcome right away, with no agreement needed.

Sign off every commit to certify the
[Developer Certificate of Origin](https://developercertificate.org/) — you wrote
the change, or you have the right to submit it under these terms:

```bash
git commit -s -m "Your commit message"
```

`docs/licensing.md` answers what the license permits (forking, modifying,
commercial use), what it requires in return, and when the commercial license
applies. Note that the AGPL's source obligation runs to the users of *your*
modified version, not upstream: a fork may keep its changes from this project
entirely, and that is within the license.
