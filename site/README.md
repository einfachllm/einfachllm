# site/

The public website: the landing page that presents einfachllm as a gateway, and
the end-user handbook. Built with [VitePress](https://vitepress.dev). `npm run build`
produces a static site that any static host (e.g. GitHub Pages) can serve.

```bash
cd site
npm install
npm run dev      # http://localhost:5173
npm run build    # static output in .vitepress/dist
```

## What lives where

| Path | Content | Edit? |
| --- | --- | --- |
| `index.md` | landing page | yes |
| `handbook/` | end-user handbook | yes |
| `editions.md` | editions and support | yes |
| `reference/` | operator reference, mirrored from `docs/` | **no — generated** |
| `public/img/` | admin-UI screenshots used by the handbook | regenerate, see below |
| `blog/` | blog posts, listed automatically | yes |
| `llms.txt` (build output only) | AI-friendly index, generated from the gateway's `GET /llms.txt` (`rust/dataplane/dataplane/src/docs_index.rs`) with links to this site's pages; written only when `SITE_URL` is set | **no — generated** |

The site is English only.

`npm run build` runs `scripts/sync-reference.mjs` first, which copies `docs/**`
into `reference/` — plus the root `CHANGELOG.md` as `reference/changelog.md`,
the release-notes page — and rewrites the links that escape the repo's `docs/`
directory into absolute GitHub URLs. The directory is git-ignored: `docs/` (and
`CHANGELOG.md`) stay the single source of truth, and the site picks up edits on
the next build. The sync fails when `CHANGELOG.md` is missing from the build
context, so any Dockerfile or CI job that builds the site must provide it.

## Blog

A post is one markdown file in `blog/`. Name it
`YYYY-MM-DD-short-slug.md` (the file name is the URL) and start it with:

```markdown
---
title: "Post title"
date: 2026-12-01
author: Your Name
description: One or two sentences — shown in the post list and as the page description.
prev: false
next: false
---

# Post title

Text …
```

`title` and `date` are required; the list on `/blog/` is built
from them at build time, newest first, so there is no index to edit. Add
`draft: true` to keep a post out of the list while you work on it — the page
still builds and can be previewed by its URL. Images go in `public/img/blog/` and are
referenced as `/img/blog/name.png`. Check with `npm run dev` before pushing.

## Audiences

The split is deliberate and worth keeping:

- **Handbook** — someone who was handed an `ein_…` key. No YAML, no deployment,
  no admin API.
- **Reference** (`docs/`) — someone who runs the gateway. English, dense,
  complete.

A page that starts explaining `providers.yaml` belongs in `docs/`, not in the
handbook.

## Landing page

`index.md` holds the text; its styles are in `.vitepress/theme/home.css`, its
parts (`HomeDoor`, `InstallTabs`, `LivePreview`, `GitHubStar`, `HomeIcon`) next
to it. The page is dark in both modes. Its typefaces are npm packages built
into the site, so the page loads nothing from another host. The commands in
`InstallTabs.vue` repeat `docs/quickstart.md`; change them together.

"Star on GitHub" links to the repository, where starring is one click. The
number is `GITHUB_STARS` at build time (the Pages workflow reads it from the
GitHub API), so it is as fresh as the last publish; without the variable the
button has no number.

## Release history

The landing page's "How it grew" umbrella (`.vitepress/theme/ReleaseUmbrella.vue`)
draws `.vitepress/theme/history.json`: per release, its version, date, a short
title and a few highlights per theme (`apis`, `agents`, `gov`, `sec`, `ops`).
`scripts/sync-reference.mjs` fails the build unless that file lists exactly the
releases in `CHANGELOG.md`, with the same dates, so cutting a release means
adding its entry here too. Pick highlights a visitor would recognise, not every
changelog line.

## Screenshots

`public/img/ui-*-en.png` show the real admin SPA (sign-in, dashboard,
playground, usage, and as the master-key operator teams, keys, models,
policies, audit and compliance) in English. They were taken against a throwaway local instance: SQLite,
a demo tenancy (Muster AG / Produktteam), and a mock upstream so the playground
shows a real answer with real latency and cost. No production data, no real key
— the key fields are masked password inputs.

They go stale when the SPA changes; retake them all together so they show
the same release and the same data. `scripts/screenshots/run.sh` does the whole
job: it boots the release binary on a throwaway SQLite database with the demo
tenancy in `scripts/screenshots/demo.yaml`, points both providers at a local
fake upstream (`upstream.mjs`), sends a day's traffic through `/v1`, spreads it
over the last 24 hours (`backdate.mjs`) and photographs the pages with
Playwright at 1180px, `deviceScaleFactor: 2` (`capture.mjs`), writing straight
into `public/img/`. Build first:

```bash
(cd rust/dataplane && cargo build --release)
(cd frontend && npm ci && npm run build)
site/scripts/screenshots/run.sh
```

If the installed Chromium does not match the pinned Playwright, pass its path
as `PLAYWRIGHT_CHROMIUM_EXECUTABLE`. The playground image's height follows the
longer answer, the dashboard's and each `ui-admin-*` image's the page content; the
landing page shows the top 5:3 of each.

The clickable demo at the top of the root `README.md` uses the same pictures in a
window frame (`docs/readme-demo/`). After retaking the screenshots, run
`node site/scripts/screenshots/readme.mjs`. Each picture there links to its page
in the live preview below.

The landing page's demo video (`public/video/walkthrough.mp4` and its poster
`walkthrough-poster.jpg`) comes from the same demo instance:
`RECORD_VIDEO=1 site/scripts/screenshots/run.sh` plays an animated intro on the
problem the gateway solves, then tours the console with Playwright
(`record.mjs`: captions, chapter bar, zoom and cursor are drawn in for the
recording) and encodes the clips with ffmpeg. Playwright's own ffmpeg must be
installed (`npx playwright install ffmpeg` in `frontend/`). Re-record it with
the screenshots when the SPA changes.

## Live preview

The landing page's "Launch the live console" opens the admin SPA of a published
release, clickable, at `live/`. GitHub Pages runs no server, so
`scripts/live-preview/runtime.js` answers the SPA's API calls in the browser:

- The SPA is the release's own bundle. Only its mount path (`/admin/app`) and
  the gateway address in copy-and-paste snippets are replaced.
- Lists and settings are the answers a real gateway of that release gave for
  the demo company, recorded at build time together with its whole request log.
  Dates are moved so that the traffic is always the last two days.
- Dashboard, usage, performance and budget figures are computed from that log.
  `build.mjs` asks the real gateway the same questions and fails when an answer
  differs, so a release that changes them needs `runtime.js` updated.
- Playground requests, and keys, teams, organizations and users a visitor
  creates or changes, live in the page's memory until a reload. Playground
  answers are samples. Every other write is refused with a message.

`.github/workflows/pages.yml` builds it from the latest release on every
publish and then clicks through it (`check.mjs`). To do the same by hand, with
an unpacked Linux release in `$REL`:

```bash
(cd site && LIVE_PREVIEW=v0.6.0 SITE_BASE=/einfachllm/ npm run build)
GATEWAY_BIN=$REL/einfachllm SPA_DIR=$REL/static/app SITE_BASE=/einfachllm/ \
  LIVE_PREVIEW_OUT=$PWD/site/.vitepress/dist/live site/scripts/screenshots/run.sh
(cd frontend && npm ci)
SITE_BASE=/einfachllm/ node site/scripts/live-preview/check.mjs site/.vitepress/dist
```

`LIVE_PREVIEW` is the version the landing page names; without it the section
shows only the screenshots. That is the case for the copy the gateway serves at `/docs`, where the
real console is next door.

## Base path

The build must know where it will be mounted, because every link and asset
URL is generated absolute. The gateway serves it at `/docs` (the image does
this for you, with `SITE_BASE=/docs/`), so build locally with
`SITE_BASE=/docs/ npm run build` when you want the running gateway to serve
it. A GitHub Pages project site lives under `/<repo>/` and needs
`SITE_BASE=/einfachllm/` instead; with a custom domain, build without
`SITE_BASE` and add a `CNAME` file to `public/`.

Link previews (the card X, LinkedIn or Slack show for a shared link) need
absolute URLs, so the `og:`/`twitter:` tags are written only when `SITE_URL`
names the host the site is published on, without the base — the Pages workflow
sets `SITE_URL=https://einfachllm.github.io`. A page picks its preview image
with `image:` in its frontmatter; the default is the demo video's poster.
`demo.md` is the page to share for the product demo.

## Publishing

The gateway image ships the site built in: `docker/Dockerfile` runs this
build with `SITE_BASE=/docs/` and copies the output to
`/app/static/docs`, so `/docs` works on every deployed instance. Nothing
else is needed for that path.

For GitHub Pages, `.github/workflows/pages.yml` builds with
`SITE_BASE=/einfachllm/` and publishes to `https://einfachllm.github.io/einfachllm/`. The
live preview in it comes from the latest release, not from the commit.
It runs only when started by hand (Actions → pages → Run workflow), never on
push; set Settings → Pages → Source to "GitHub Actions" once before the first
run. For any other static host, build with the matching `SITE_BASE` and upload
`.vitepress/dist` yourself. Note that GitHub Pages for private repositories requires a plan
that offers it (Pro, Team or Enterprise Cloud) — on Free the enablement is
refused. On Pro and Team the *published site* is public even though the
repository is not; only Enterprise Cloud can restrict who may read it.
