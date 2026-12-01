// The Playground calls the gateway with a real per-tenant API key (never the
// master key — see Playground.tsx). Once typed into the Playground, stash it
// for the tab so it is not asked for again. sessionStorage only (cleared on
// tab close and on logout).
//
// Residual risk (security audit L-09): the key sits on the admin origin, so a
// script injected into any page served from that host can read it. The docs
// site under `/docs` shares the host; its CSP now sets `connect-src 'none'`
// (see dataplane/src/security_headers.rs) so such a script has no way to send
// the key anywhere. The admin SPA still needs `connect-src 'self'`, so a
// same-origin script there could exfiltrate it — but a script running in the
// SPA can already call the admin API as the session anyway, so the Playground
// key adds no privilege of its own. Keeping it in a module variable instead
// was rejected: a reload would re-prompt on every refresh, which breaks the
// documented "type it once per tab" UX. The key is a per-tenant key, never an
// admin credential, and `clearPlaygroundKey` runs on both logout paths
// (App.tsx: the cookie session's logout and the SSO sign-out).
const STORAGE_KEY = "einfachllm.playground_key";

export function rememberPlaygroundKey(key: string): void {
  sessionStorage.setItem(STORAGE_KEY, key);
}

export function loadPlaygroundKey(): string {
  return sessionStorage.getItem(STORAGE_KEY) ?? "";
}

export function clearPlaygroundKey(): void {
  sessionStorage.removeItem(STORAGE_KEY);
}
