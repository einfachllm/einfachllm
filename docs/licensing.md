# Licensing

einfachllm is licensed under the **GNU Affero General Public License, version 3
only** (SPDX: `AGPL-3.0-only`). The whole repository is under that one license:
there is no `enterprise/` directory and no feature behind a different license
inside this repository.

The licensor and copyright holder is **Oleksandr Levchenko**, the einfachllm
maintainer; contributors keep the copyright in their contributions and license
them to the licensor under the [CLA](../CLA.md). Besides the AGPL, the licensor offers
einfachllm under a **commercial license** for organizations that cannot or do
not want to meet the AGPL's obligations (see [below](#commercial-license)).

This repository is first published under `AGPL-3.0-only`. Earlier commits in
the private development history were never publicly distributed under another
license.

## What the license permits

You may use, copy, modify and distribute einfachllm, in source or binary form,
privately or commercially, inside your own organization or as a service to
others. The license also grants a patent license from every contributor for
their contributions (section 11).

## What the license requires

| Obligation | In practice |
| --- | --- |
| Keep it under the AGPL | A modified version or a work based on einfachllm that you distribute or offer over a network is licensed as a whole under `AGPL-3.0-only` (section 5(c)). |
| Provide the source when you distribute | Shipping a binary, an image or a modified copy to someone else means offering them the complete corresponding source under the same license (sections 4–6). |
| Provide the source to network users | If you **modify** einfachllm and let users interact with it over a network, offer those users the corresponding source of your version (section 13). |
| Ship the license | Include `LICENSE` (and keep `NOTICE`) with every copy. |
| Mark your changes | Modified files must carry a prominent notice that you changed them, and when (section 5(a)). |
| Keep existing notices & UI attribution | Retain copyright and license notices from the source, and preserve reasonable legal notices and visible `einfachllm` project attribution in the web UI / admin SPA of distributed or network-facing versions (additional term under section 7(b)). |

Running an **unmodified** einfachllm — internally or for others — triggers no
source obligation beyond pointing to this repository when you hand someone a
copy.

Applications that only call einfachllm over its HTTP APIs (`/v1`, `/mcp`,
`/a2a`, the admin API) are, in the licensor's understanding, separate programs:
the AGPL does not extend to them. The same holds for the upstream model
providers einfachllm routes to.

## Commercial license

A commercial license from the licensor replaces the AGPL obligations above —
for example, to ship a modified einfachllm inside a proprietary product, to run
a modified version without publishing its source, to white-label the UI or
remove `einfachllm` branding and attribution notices, or where a company policy
excludes AGPL software. Support, integration and consulting are available as
well. Contact: info@levchenko-it.com.

## The name

Under AGPL-3.0 section 7(e), the license grants no rights to the **name**
"einfachllm" or other trademarks. A fork may describe itself as "based on
einfachllm", but cannot call itself einfachllm, use the name to promote itself,
or imply that it is the official project.

## Contributions

The project accepts bug reports, feature requests and security reports from
anyone. It does **not** accept pull requests that add features; accepted code
is limited to bug fixes and to patches the maintainer asked for in an issue.
See [`CONTRIBUTING.md`](../CONTRIBUTING.md) for the process and the reasons.

Accepted contributions come in under `AGPL-3.0-only` together with the
[Contributor License Agreement](../CLA.md), which lets the licensor (or a
successor the project's rights pass to) also offer
your contribution under the commercial license. You keep the copyright to your
contribution. Sign off every commit to certify the
[Developer Certificate of Origin](https://developercertificate.org/)
(`git commit -s`).

Nothing in the AGPL obliges a fork to send its changes upstream. Section 13's
source obligation runs to the users interacting with *your* modified version over
a network, not to this project: a company may fork einfachllm, modify it and keep
those modifications from the upstream repository indefinitely. The obligations it
cannot escape are the copyleft in section 5, the attribution and trademark terms
in [`NOTICE`](../NOTICE), and the commercial license as the alternative to all of
them.

This file describes the license; it is not legal advice.
