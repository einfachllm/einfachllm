<!--
Read this first — it decides whether your PR is reviewed at all.

Feature PRs are accepted and reviewed as time allows, not right away. Open a
feature request first and describe your situation, so the scope is agreed before
the code: https://github.com/einfachllm/einfachllm/issues/new/choose

A bug fix is welcome too; it starts as an issue with a reproduction, and the
problem is confirmed there first. See
CONTRIBUTING.md for why, and for the review bar (golden case, route-access and
tenant-scope coverage, both SQL dialects).

Title convention: end with the issue reference, e.g. "Fix X when Y (#123)".
-->

## What and why

<!-- What changes, and what problem it solves. Link the issue. -->

Closes #

## Why this PR should be reviewed

<!--
The issue where this was discussed and the problem confirmed. If you cannot
link one, open it first — a patch that skips that step is closed unread.
-->

Issue: #

## How it was verified

<!--
Not "the tests pass" — what you actually ran and what it proved. A new test,
a manual request against a local run, a rendered Helm template.
-->

- [ ] `cargo test` (from `rust/dataplane/`; re-recorded the golden file if a behaviour change was intended)
- [ ] `cargo clippy --release -- -D warnings && cargo fmt --check`

## Checklist

- [ ] The diff is surgical — every changed line traces to the issue
- [ ] No new feature, option or behaviour beyond what the issue describes
- [ ] `CHANGELOG.md` updated under `## [Unreleased]`, or the change is invisible to users
- [ ] Docs under `docs/` updated, or no behaviour a user configures has changed
- [ ] A schema change ships as a `Migration` in `rust/dataplane/core/src/schema.rs` (see `docs/migrations.md`)
- [ ] No secrets, prompt content, or response content added to logs
- [ ] Every commit is signed off (DCO), and I agree to the CLA in `CLA.md` (first contribution: add its sentence to the description above)

## AI-assisted work

<!--
AI tools are fine to use, but you own every line. Do not submit code you have
not read and cannot explain: if a reviewer asks how a line works and you cannot
answer, the patch is closed. No agent identity, co-author trailer, session link
or "generated with …" footer anywhere in the PR or its commits.
-->

- [ ] No AI tools were used for this change, **or** I disclose here which tool and how much of the change it produced, and I have read and can explain every line:
