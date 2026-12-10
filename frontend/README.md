# Admin SPA (frontend)

React + Vite + TypeScript + Tailwind admin UI, served by the gateway at `/admin/app`.
This **replaced** the server-rendered Jinja admin UI (now deleted; `/admin/ui`
redirects here). Pages, grouped as in the sidebar:

- **Overview** — Dashboard, Performance
- **Traffic** — My usage, Requests, Sessions
- **Gateway** — Models, Providers (health + EU catalog), Hardware, MCP servers,
  streaming Playground
- **Access & Governance** — Governance overview, Organizations, Users, Teams,
  Keys (mint/rotate/revoke, plus a per-key detail page), Policies, Audit,
  Compliance (EU AI Act overview)
- **Settings** — Setup guide (first-run wizard), Settings, Config (the database
  metadata editor; secrets stay unresolved)

## Develop

```bash
cd frontend
npm install
npm run dev          # http://localhost:5173/admin/app  (proxies admin endpoints and /v1 → :8000)
```

Run the gateway in another shell (`cargo run --release -- serve --no-browser`
from `rust/dataplane/`) so the proxied API + auth endpoints are live.

## Build

```bash
npm run build        # tsc + vite → frontend/dist
```

The output is **gitignored**; the gateway serves it from `frontend/dist` when
present (`EINFACHLLM_SPA_DIR` overrides; otherwise `/admin/app` is a 404). The
Docker image builds it in a `node` stage and ships it at `/app/static/app`.
There is CI for this — `.github/workflows/ci.yml` runs `npm test` and
`npm run build` on every pull request and push to `main` — but run
`npm run build` locally before pushing anyway, so the type check (`tsc` runs
first, so it is part of the build) fails on your machine and not on a runner.

## Auth

Login offers the methods the deployment enables: username + password (with TOTP
and/or a WebAuthn passkey when enrolled), a personal API key, the master key
(while `access.login.master_key` is on), and OIDC SSO when configured. A
successful login sets a signed, httpOnly session cookie (HMAC-keyed by the
master key — see `rust/dataplane/core/src/session.rs`), and every `/admin/*`
call authenticates with it. Each endpoint enforces its own permission; see
`docs/admin-auth.md` and `docs/sso.md`.

## Layout

- `src/api.ts` — typed fetch client (cookie-based).
- `src/App.tsx` — auth gate + app shell + nav groups + routes.
- `src/pages/` — one file per page listed above, plus `Login` and `KeyDetail`.
- `src/components/ui.tsx` — minimal shadcn-style primitives (Button, Input,
  Select, Card, Field, Kpi, Tag, Seg, CopyButton).
- `src/lib/format.ts` — currency-aware money formatting (driven by `/admin/api/meta`).

## Playground

Choose one model, or add a second and third model for simultaneous comparison.
Each model has its own system prompt, temperature, top_p, token limit, stop
sequences, JSON mode and streaming setting. Settings remain editable between
that model's requests, independently of the other columns.

Models can be added during a conversation, including while another model is
responding. A new column inherits the first column's context up to the latest
user question; earlier assistant replies keep their original model attribution.
Use Regenerate to answer that question with the new model, or send a follow-up
to all columns. Each subsequent request uses that column's own conversation.
The × next to each model selector removes that specific column and cancels only
its active request. At least one column stays available.
Reasoning is displayed separately when the upstream returns `reasoning_content`
or `reasoning`; the current native Anthropic adapter does not forward thinking.
Stop and regenerate work per model. Enter sends; Shift+Enter inserts a newline.

Save explicitly to keep a named conversation in this browser, including reasoning
and model settings. Saved conversations survive sign-out and are shared by users
of that browser profile. They are not synchronized to the gateway; API credentials
are excluded. The limit is 50 conversations / 4 MiB; existing saves are never evicted
automatically. Save before navigating away from the Playground.

The existing shared Card, Field, Input, Select, Button, Seg and CopyButton components
are reused. `react-markdown` and `remark-gfm` replace the former limited parser to
support tables, nested lists and fenced code. Raw HTML and remote images are not
rendered. The Playground is loaded separately from the rest of the admin SPA.

### Tests (Node 22.6+)

```bash
npm ci
npm test
npx playwright install chromium  # once
npm run test:browser
```

`npm test` also runs the "Copy as curl" commands through `bash`, so it needs
`bash` and `jq` on the `PATH`.

Browser tests serve the production build with a local HTTP/SSE fixture; they do
not require provider credentials. `PLAYWRIGHT_CHROMIUM_EXECUTABLE` optionally
selects an existing Chromium binary. Set `PLAYGROUND_SCREENSHOTS` to a directory
to capture desktop and mobile comparison views.
