// The gateway side of the website's live preview, running in the visitor's
// browser. The page around it is the released admin SPA, unmodified except for
// its mount path (build.mjs); this script is loaded before it and answers its
// API calls, so nothing is ever sent to a server.
//
// What it answers from is recorded from a real gateway of the same release
// (data.json, written by build.mjs): the lists, and every request-log row.
// Figures (dashboard, usage, performance, budgets) are computed from those rows
// the way core/src/stats does; build.mjs compares them with the real
// gateway's answers and fails on any difference. Requests sent from the
// playground, and new keys, teams, orgs and users, live in this page's memory
// and are gone on reload. Everything else that writes is refused with a message.
(() => {
  "use strict";
  const HOUR = 3_600_000;
  const DAY = 24 * HOUR;
  const SPAN = { "1h": HOUR, "24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY };
  const NOT_HERE = "Not part of the live preview. Run einfachllm yourself to try this: the quickstart takes a few minutes.";

  class Refusal extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }

  function createGateway(data, clock = Date.now) {
    // The recording is moved to the present in whole hours, so "last 24 hours"
    // is always full and hour buckets stay aligned.
    const shift = Math.max(0, Math.floor((clock() - Date.parse(data.recorded)) / HOUR)) * HOUR;
    const moved = (iso) => new Date(Date.parse(iso) + shift).toISOString();
    const month = (add) => { const d = new Date(clock()); return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + add, 1)).toISOString().replace(".000", ""); };
    const revive = (key, value) => {
      if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(value)) return value;
      if (key === "starts_at") return month(0);
      if (key === "resets_at") return month(1);
      return shift ? moved(value) : value;
    };
    const recorded = new Map(data.paths.map(([path, body]) => [path, data.bodies[body]]));
    const load = (path) => { const raw = recorded.get(path); return raw === undefined ? undefined : JSON.parse(raw, revive); };

    const n = data.rows.length;
    const rows = Array.from({ length: n }, (_, i) => {
      const row = {};
      for (const [name, col] of data.rows.columns) row[name] = Array.isArray(col) ? col[i] : col.all;
      row.ts = shift ? moved(row.ts) : row.ts;
      return row;
    });
    const at = new WeakMap();
    const time = (row) => { let t = at.get(row); if (t === undefined) at.set(row, (t = Date.parse(row.ts))); return t; };

    const state = {
      signedIn: true,
      session: load("/admin/session"),
      keys: load("/admin/api/keys"),
      teams: load("/admin/api/teams"),
      orgs: load("/admin/api/orgs"),
      users: load("/admin/api/users"),
      policies: load("/admin/api/policies"),
      audit: load("/admin/api/audit").items,
      created: {},
    };
    const catalog = load("/admin/api/model-catalog");
    const model = (name) => catalog.find((m) => m.name === name);

    // ---- figures -----------------------------------------------------------
    const sum = (list, f) => list.reduce((acc, row) => acc + f(row), 0);
    const mean = (list, f) => { const v = list.map(f).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
    const ok = (list) => list.filter((r) => r.status === "success");
    const total = (r) => r.tokens_in + r.tokens_out;
    const rate = (served, failed) => (served + failed ? failed / (served + failed) : 0);
    const saved = (r) => {
      if (r.provider_type !== "local") return 0;
      const m = model(r.model);
      return ((m?.reference_input_price ?? 0) * r.tokens_in + (m?.reference_output_price ?? 0) * r.tokens_out) / 1e6 - r.cost;
    };
    const tokens = (list) => ({
      tokens: sum(list, total), tokens_in: sum(list, (r) => r.tokens_in), tokens_out: sum(list, (r) => r.tokens_out),
      cached_tokens: sum(list, (r) => r.cached_tokens), cache_write_tokens: sum(list, (r) => r.cache_write_tokens),
      reasoning_tokens: sum(list, (r) => r.reasoning_tokens), cost: sum(list, (r) => r.cost),
    });
    const averages = (list) => ({ avg_latency_ms: mean(ok(list), (r) => r.latency_ms) ?? 0, avg_ttft_ms: mean(list, (r) => r.ttft_ms) ?? 0 });

    function summary(list) {
      const served = ok(list).length, failed = list.length - served;
      return {
        requests: served, ...tokens(list), tool_calls: sum(list, (r) => r.tool_call_count), ...averages(list),
        local_savings: sum(list, saved),
        tokens_local: sum(list.filter((r) => r.provider_type === "local"), total),
        tokens_cloud: sum(list.filter((r) => r.provider_type === "cloud"), total),
        errors: failed, error_rate: rate(served, failed),
        response_cache_hits: list.filter((r) => r.response_cache_hit).length,
        response_cache_saved_tokens: sum(list, (r) => r.response_cache_saved_tokens),
        response_cache_saved_cost: sum(list, (r) => r.response_cache_saved_cost),
      };
    }

    /** The rows a query's window (or since/until) covers, and its bucket. */
    function select(q, extra = () => true) {
      const now = clock();
      const since = q.get("since") ? Date.parse(q.get("since")) : null;
      const until = q.get("until") ? Date.parse(q.get("until")) : null;
      const window = q.get("window") ?? "all";
      let from = since, to = until, bucket;
      if (since === null && until === null) {
        const span = SPAN[window];
        if (!span && window !== "all") throw new Refusal(400, `unknown window '${window}'`);
        from = span ? now - span : null;
        if (span && q.get("previous") === "true") { to = from; from -= span; }
        bucket = window === "1h" ? "minute" : window === "24h" ? "hour" : "day";
      } else {
        if (since !== null && until !== null && until <= since) throw new Refusal(400, "until must be after since");
        const span = since === null ? Infinity : (until ?? now) - since;
        bucket = span <= 3 * HOUR ? "minute" : span <= 3 * DAY ? "hour" : "day";
      }
      const team = q.get("team_id");
      const list = rows.filter((r) => (from === null || time(r) >= from) && (to === null || time(r) < to) && (!team || r.team_id === team) && extra(r));
      return { list, window, bucket, seconds: from === null || to !== null ? null : (now - from) / 1000 };
    }
    const label = (row, bucket) => {
      const iso = row.ts;
      return bucket === "day" ? iso.slice(0, 10) : bucket === "hour" ? iso.slice(0, 13).replace("T", " ") + ":00" : iso.slice(0, 16).replace("T", " ");
    };
    function group(list, key) {
      const out = new Map();
      for (const row of list) { const k = key(row); if (k == null) continue; out.has(k) ? out.get(k).push(row) : out.set(k, [row]); }
      return out;
    }
    const sorted = (map) => [...map].sort(([a], [b]) => (a < b ? -1 : 1));

    function timeseries(sel) {
      const points = sorted(group(sel.list, (r) => label(r, sel.bucket))).map(([bucket, list]) => {
        const served = ok(list).length, failed = list.length - served;
        return { bucket, requests: served, tokens: sum(list, total), cost: sum(list, (r) => r.cost), avg_latency_ms: averages(list).avg_latency_ms, errors: failed, error_rate: rate(served, failed) };
      });
      return { window: sel.window, bucket: sel.bucket, points };
    }

    function series(q) {
      const sel = select(q);
      const groupBy = q.get("group_by") ?? "model", metric = q.get("metric") ?? "cost";
      const column = { model: "model", provider: "provider_id", team: "team_id" }[groupBy];
      const value = metric === "requests" ? (r) => (r.status === "success" ? 1 : 0) : metric === "tokens" ? total : (r) => r[metric];
      const cells = sorted(group(sel.list, (r) => label(r, sel.bucket)));
      const ranked = [...group(sel.list, (r) => r[column])]
        .map(([key, list]) => [key, sum(list, value)])
        .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
      const top = ranked.slice(0, Number(q.get("limit") ?? 6)).map(([key]) => key);
      const out = top.map((key) => {
        const values = cells.map(([, list]) => sum(list.filter((r) => r[column] === key), value));
        const entry = { key, values, total: values.reduce((a, b) => a + b, 0) };
        if (groupBy === "team") entry.name = state.teams.find((t) => t.id === key)?.name ?? null;
        return entry;
      });
      const rest = cells.map(([, list], i) => { const v = sum(list, value) - out.reduce((a, s) => a + s.values[i], 0); return v > 1e-9 ? v : 0; });
      return {
        window: sel.window, bucket: sel.bucket, group_by: groupBy, metric, buckets: cells.map(([b]) => b), series: out,
        other: rest.some((v) => v) ? { key: "other", values: rest, total: rest.reduce((a, b) => a + b, 0) } : null,
      };
    }

    const DIMENSION = { models: "model", providers: "provider_id", teams: "team_id", keys: "api_key_id" };
    function top(list, dimension, limit) {
      const column = DIMENSION[dimension];
      return [...group(list, (r) => r[column])]
        .map(([key, g]) => ({
          [column]: key, requests: ok(g).length, ...tokens(g), ...averages(g),
          ...(dimension === "teams" ? { team_name: state.teams.find((t) => t.id === key)?.name ?? null } : {}),
        }))
        .sort((a, b) => b.requests - a.requests)
        .slice(0, limit);
    }

    function performance(q) {
      const name = q.get("model"), provider = q.get("provider");
      const sel = select(q, (r) => (!name || r.model === name) && (!provider || r.provider_id === provider));
      const table = (column) => [...group(sel.list, (r) => r[column])].map(([key, all]) => {
        const g = ok(all), failed = all.filter((r) => r.status !== "success");
        const latency = g.map((r) => r.latency_ms).sort((a, b) => a - b);
        const pct = (p) => latency[Math.max(0, Math.ceil(latency.length * p) - 1)] ?? 0;
        const decode = g.filter((r) => r.ttft_ms != null && r.latency_ms > r.ttft_ms);
        const ms = sum(decode, (r) => r.latency_ms - r.ttft_ms);
        return {
          [column]: key, requests: g.length, avg_latency_ms: mean(g, (r) => r.latency_ms) ?? 0,
          p50_latency_ms: pct(0.5), p95_latency_ms: pct(0.95), p99_latency_ms: pct(0.99), avg_ttft_ms: mean(g, (r) => r.ttft_ms) ?? 0,
          avg_gateway_overhead_ms: mean(g, (r) => r.gateway_overhead_ms), avg_upstream_ttfb_ms: mean(g, (r) => r.upstream_ttfb_ms),
          tokens_per_second: ms > 0 ? (sum(decode, (r) => r.tokens_out) / ms) * 1000 : null,
          errors: failed.length,
          errors_4xx: failed.filter((r) => r.status_code >= 400 && r.status_code < 500).length,
          errors_5xx: failed.filter((r) => r.status_code >= 500).length,
          error_rate: rate(g.length, failed.length), rps: sel.seconds ? g.length / sel.seconds : null,
        };
      }).sort((a, b) => b.requests - a.requests);
      return { window: sel.window, window_seconds: sel.seconds, model: name, provider, providers: table("provider_id"), models: table("model") };
    }

    // ---- budgets and limits ------------------------------------------------
    const NO_POLICY = { source: "none", name: null, rpm: null, tpm: null, successful_rpm: null };
    const NO_BUDGET = { source: "none", name: null, windows: [] };
    const budgetOf = (level, id) => {
      const row = state.policies.budgets.find((b) => b.level === level && b.id === id);
      return row ? { source: row.source, name: row.policy, windows: row.windows } : NO_BUDGET;
    };
    function effectiveLimits(user, team, name) {
      const org = state.teams.find((t) => t.id === team)?.org_id;
      const scope = (level, id) => ({ policy: NO_POLICY, budget: budgetOf(level, id) });
      const none = { policy: NO_POLICY, budget: NO_BUDGET };
      const out = { user_id: user, team_id: team, key: { policy: null, budget: null }, member: none, team: scope("team", team), org: { id: org, ...scope("org", org) } };
      if (name) {
        out.model = { name, ...none };
        out.providers = [{ id: model(name)?.provider, ...none }];
      }
      const windows = ["team", "org"].flatMap((s) => out[s].budget.windows.map((w) => ({ scope: s, period: w.period, amount: w.amount, remaining: w.remaining })));
      windows.sort((a, b) => a.remaining - b.remaining);
      return { ...out, binding: { rpm: null, tpm: null, successful_rpm: null, budget: windows[0] ?? null } };
    }
    /** Follow an org's or team's `budget_policy` in the budget overview. */
    function syncBudget(level, row) {
      const list = state.policies.budgets;
      const i = list.findIndex((b) => b.level === level && b.id === row.id);
      const policy = state.policies.budget_policies.find((p) => p.name === row.budget_policy);
      if (!policy) { if (i >= 0) list.splice(i, 1); return; }
      const next = { level, id: row.id, name: row.name, policy: policy.name, source: "attached", windows: (policy.active?.body.windows ?? []).map((w) => {
        const calendar = w.period === "calendar_month", lifetime = w.period === "lifetime";
        return { period: w.period, amount: w.amount, spend: row.spend, spent_share: row.spend / w.amount, remaining: Math.max(0, w.amount - row.spend), rolling: !calendar && !lifetime, lifetime, starts_at: calendar ? month(0) : null, resets_at: calendar ? month(1) : null };
      }) };
      if (i >= 0) list[i] = next; else list.push(next);
    }
    function spend(key, cost) {
      const team = state.teams.find((t) => t.id === key.team_id);
      const org = state.orgs.find((o) => o.id === team?.org_id);
      for (const row of [key, team, org]) if (row) row.spend += cost;
      for (const [level, row] of [["team", team], ["org", org]]) {
        for (const w of state.policies.budgets.find((b) => b.level === level && b.id === row?.id)?.windows ?? []) {
          w.spend += cost; w.spent_share = w.spend / w.amount; w.remaining = Math.max(0, w.amount - w.spend);
        }
      }
    }

    // ---- writes (this page only) -------------------------------------------
    const hex = (bytes) => [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
    const uuid = () => hex(16).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
    const nowIso = () => new Date(clock()).toISOString();
    function log(action, target, team = null) {
      state.audit.unshift({ id: (state.audit[0]?.id ?? 0) + 1, ts: nowIso(), actor: "master", actor_kind: "master", actor_label: null, action, target, team_id: team, request_id: uuid() });
    }
    const find = (list, id) => { const row = list.find((r) => r.id === id); if (!row) throw new Refusal(404, "not found"); return row; };
    const drop = (list, id) => { find(list, id); list.splice(list.findIndex((r) => r.id === id), 1); };
    const unique = (list, id) => { if (!id) throw new Refusal(422, "an id is required"); if (list.some((r) => r.id === id)) throw new Refusal(409, `${id} already exists`); };
    /** Apply a create/patch body to a row: only fields the row has, `clear_x` empties x. */
    function apply(row, body) {
      for (const [k, v] of Object.entries(body)) {
        if (k.startsWith("clear_")) { if (v && k.slice(6) in row) row[k.slice(6)] = Array.isArray(row[k.slice(6)]) ? [] : null; }
        else if (k in row && k !== "id" && k !== "spend" && k !== "teams") row[k] = v;
      }
      return row;
    }
    const blank = (sample) => Object.fromEntries(Object.entries(sample).map(([k, v]) => [k, Array.isArray(v) ? [] : typeof v === "boolean" ? false : typeof v === "number" ? 0 : v && typeof v === "object" ? {} : null]));
    const memberships = (user, teams) => {
      user.teams = Object.keys(teams).sort();
      user.team_roles = Object.fromEntries(Object.entries(teams).filter(([, role]) => role));
    };
    const revokeWhere = (test) => { const hit = state.keys.filter((k) => !k.revoked && test(k)); for (const k of hit) k.revoked = true; return hit.length; };
    const blankKey = blank(state.keys[0]), blankTeam = blank(state.teams[0]), blankOrg = blank(state.orgs[0]), blankUser = blank(state.users[0]);

    function mint(row) {
      const secret = "ein_preview-" + hex(16);
      const key = { ...structuredClone(blankKey), ...row, id: hex(16), prefix: secret.slice(0, 12), spend: 0, revoked: false, credential: "secret" };
      state.keys.unshift(key);
      state.created[key.id] = nowIso();
      return { id: key.id, key: secret, prefix: key.prefix, name: key.name };
    }

    const WRITES = [
      ["POST", /^\/admin\/login$/, () => { state.signedIn = true; return state.session; }],
      ["POST", /^\/admin\/(?:sso\/)?logout$/, () => { state.signedIn = false; return { authenticated: false, redirect_url: null }; }],
      ["POST", /^\/admin\/keys$/, (_, b) => {
        if (b.workload) throw new Refusal(403, NOT_HERE);
        const team = find(state.teams, b.team_id), user = find(state.users, b.user_id);
        const made = mint(apply({ ...structuredClone(blankKey), team_id: team.id, team_name: team.name, user_id: user.id, user_label: user.email ?? user.id }, { ...b, delegation_client: null }));
        log("key.mint", made.id, team.id);
        return made;
      }],
      ["POST", /^\/admin\/keys\/([^/]+)\/rotate$/, ([id], b) => {
        const old = find(state.keys, id);
        const made = mint(structuredClone(old));
        if (!b.grace_seconds) old.revoked = true;
        log("key.rotate", id, old.team_id);
        return { ...made, replaces: id, previous_valid_until: b.grace_seconds ? new Date(clock() + b.grace_seconds * 1000).toISOString() : null };
      }],
      ["POST", /^\/admin\/keys\/([^/]+)\/revoke$/, ([id]) => { const k = find(state.keys, id); k.revoked = true; log("key.revoke", id, k.team_id); return { status: "revoked", id }; }],
      ["DELETE", /^\/admin\/keys\/([^/]+)$/, ([id]) => { const k = find(state.keys, id); drop(state.keys, id); log("key.delete", id, k.team_id); return { status: "deleted", id }; }],
      ["POST", /^\/admin\/users\/([^/]+)\/(disable|enable)$/, ([id, verb]) => { find(state.users, id).disabled = verb === "disable"; log(`user.${verb}`, id); return { status: `${verb}d`, id }; }],
      ["POST", /^\/admin\/api\/orgs$/, (_, b) => {
        unique(state.orgs, b.id);
        const org = apply({ ...structuredClone(blankOrg), id: b.id, allowed_regions: null }, b);
        state.orgs.push(org); syncBudget("org", org); log("org.create", b.id);
        return { id: b.id };
      }],
      ["PATCH", /^\/admin\/api\/orgs\/([^/]+)$/, ([id], b) => {
        const org = apply(find(state.orgs, id), b);
        if (b.clear_allowed_regions) org.allowed_regions = null;
        if (b.add_allowed_regions && org.allowed_regions) org.allowed_regions = [...new Set([...org.allowed_regions, ...b.add_allowed_regions])];
        for (const t of state.teams) if (t.org_id === id) t.org_name = org.name;
        syncBudget("org", org); log("org.update", id);
        return { id };
      }],
      ["DELETE", /^\/admin\/api\/orgs\/([^/]+)$/, ([id]) => {
        if (state.teams.some((t) => t.org_id === id) || state.users.some((u) => u.org_id === id)) throw new Refusal(409, "the organization still has teams or users");
        drop(state.orgs, id); log("org.delete", id);
        return { id };
      }],
      ["POST", /^\/admin\/api\/teams$/, (_, b) => {
        unique(state.teams, b.id);
        const org = find(state.orgs, b.org ?? b.org_id);
        const team = apply({ ...structuredClone(blankTeam), id: b.id, org_id: org.id, org_name: org.name }, b);
        state.teams.push(team); syncBudget("team", team); log("team.create", b.id, b.id);
        return { id: b.id };
      }],
      ["PATCH", /^\/admin\/api\/teams\/([^/]+)$/, ([id], b) => {
        const team = apply(find(state.teams, id), b);
        for (const k of state.keys) if (k.team_id === id) k.team_name = team.name;
        syncBudget("team", team); log("team.update", id, id);
        return { id };
      }],
      ["DELETE", /^\/admin\/api\/teams\/([^/]+)$/, ([id], _, q) => {
        find(state.teams, id);
        if (q.get("cascade") !== "true" && state.keys.some((k) => k.team_id === id && !k.revoked)) throw new Refusal(409, "the team still has active keys");
        const revoked = revokeWhere((k) => k.team_id === id);
        drop(state.teams, id); syncBudget("team", { id });
        for (const u of state.users) u.teams = u.teams.filter((t) => t !== id);
        log("team.delete", id, id);
        return { id, revoked_keys: revoked };
      }],
      ["POST", /^\/admin\/api\/(teams|orgs)\/([^/]+)\/(suspend|resume)$/, ([scope, id, verb]) => {
        const suspended = verb === "suspend";
        find(state[scope], id).suspended = suspended;
        if (scope === "orgs") for (const t of state.teams) if (t.org_id === id) t.org_suspended = suspended;
        log(`${scope.slice(0, -1)}.${verb}`, id, scope === "teams" ? id : null);
        return { id, suspended };
      }],
      ["POST", /^\/admin\/api\/users$/, (_, b) => {
        unique(state.users, b.id);
        const user = apply({ ...structuredClone(blankUser), id: b.id, org_id: find(state.orgs, b.org).id, role: "member", source: "local" }, b);
        memberships(user, b.teams ?? {}); state.users.push(user); log("user.create", b.id);
        return { id: b.id };
      }],
      ["PATCH", /^\/admin\/api\/users\/([^/]+)$/, ([id], b) => { apply(find(state.users, id), b); log("user.update", id); return { id }; }],
      ["DELETE", /^\/admin\/api\/users\/([^/]+)$/, ([id], _, q) => {
        find(state.users, id);
        if (q.get("cascade") !== "true" && state.keys.some((k) => k.user_id === id && !k.revoked)) throw new Refusal(409, "the user still has active keys");
        const revoked = revokeWhere((k) => k.user_id === id);
        drop(state.users, id); log("user.delete", id);
        return { id, revoked_keys: revoked };
      }],
      ["POST", /^\/admin\/api\/users\/([^/]+)\/teams\/([^/]+)$/, ([id, team], b) => {
        const user = find(state.users, id); find(state.teams, team);
        memberships(user, { ...Object.fromEntries(user.teams.map((t) => [t, user.team_roles[t] ?? null])), [team]: b.role ?? null });
        log("user.update", id, team);
        return { id, team, role: b.role ?? null };
      }],
      ["DELETE", /^\/admin\/api\/users\/([^/]+)\/teams\/([^/]+)$/, ([id, team]) => {
        const user = find(state.users, id);
        user.teams = user.teams.filter((t) => t !== team); delete user.team_roles[team];
        log("user.update", id, team);
        return { id, team, revoked_keys: revokeWhere((k) => k.user_id === id && k.team_id === team) };
      }],
    ];

    // ---- reads -------------------------------------------------------------
    const LOG_FILTERS = ["request_id", "model", "provider_id", "status", "api_key_id", "end_user", "agent", "session_id"];
    const page = (list, q, size) => { const from = Number(q.get("offset") ?? 0); return { total: list.length, items: list.slice(from, from + Number(q.get("limit") ?? size)) }; };
    const newest = (list) => [...list].sort((a, b) => b.id - a.id);
    const byId = (list) => [...list].sort((a, b) => (a.id < b.id ? -1 : 1));

    const READS = [
      [/^\/admin\/session$/, () => (state.signedIn ? state.session : { authenticated: false })],
      [/^\/admin\/api\/keys$/, () => state.keys],
      [/^\/admin\/api\/teams$/, () => byId(state.teams)],
      [/^\/admin\/api\/orgs$/, () => byId(state.orgs)],
      [/^\/admin\/api\/users$/, () => byId(state.users)],
      [/^\/admin\/api\/policies$/, () => {
        const attached = (name) => ["org", "team"].flatMap((scope) => byId(state[scope + "s"]).filter((r) => r.budget_policy === name).map((r) => ({ scope, id: r.id })));
        return { ...state.policies, budget_policies: state.policies.budget_policies.map((p) => ({ ...p, attachments: attached(p.name) })) };
      }],
      [/^\/admin\/api\/keys\/([^/]+)$/, ([id]) => {
        const list = rows.filter((r) => r.api_key_id === id);
        const known = load(`/admin/api/keys/${id}`);
        return { ...find(state.keys, id), created_at: state.created[id] ?? known?.created_at ?? null, last_used: list.reduce((last, r) => (last === null || r.ts > last ? r.ts : last), null), usage: summary(list) };
      }],
      [/^\/admin\/api\/keys\/([^/]+)\/timeseries$/, ([id], q) => timeseries(select(q, (r) => r.api_key_id === id))],
      [/^\/admin\/api\/keys\/([^/]+)\/effective-limits$/, ([id], q) => { const k = find(state.keys, id); return { id, ...effectiveLimits(k.user_id, k.team_id, q.get("model")) }; }],
      [/^\/admin\/api\/keys\/([^/]+)\/mcp-access$/, ([id]) => { find(state.keys, id); return { ...(load(`/admin/api/keys/${id}/mcp-access`) ?? load(`/admin/api/keys/${data.sampleKey}/mcp-access`)), id }; }],
      [/^\/admin\/api\/users\/([^/]+)\/teams\/([^/]+)\/effective-limits$/, ([u, t], q) => effectiveLimits(u, t, q.get("model"))],
      [/^\/admin\/api\/users\/([^/]+)\/membership-options$/, ([id]) => {
        const org = find(state.users, id).org_id;
        return byId(state.teams).filter((t) => t.org_id === org).map((t) => ({ id: t.id, name: t.name, roles: data.teamRoles, default_allowed: true }));
      }],
      [/^\/admin\/api\/teams\/([^/]+)\/member-limits$/, ([id]) => {
        find(state.teams, id);
        return { team_id: id, policy: NO_POLICY, budget: { source: "none", name: null }, members: byId(state.users).filter((u) => u.teams.includes(id)).map((u) => ({ user_id: u.id, email: u.email, type: u.type, team_role: u.team_roles[id] ?? null, windows: [] })) };
      }],
      [/^\/admin\/api\/key-options$/, (_, q) => {
        const team = q.get("team_id");
        return {
          cache_policies: [], ...(team ? { team_cache_policy: null } : {}),
          teams: byId(state.teams).map(({ id, name }) => ({ id, name })),
          users: team ? byId(state.users).filter((u) => u.teams.includes(team)).map(({ id }) => ({ id })) : [],
        };
      }],
      [/^\/admin\/api\/stats\/summary$/, (_, q) => summary(select(q).list)],
      [/^\/admin\/api\/stats\/timeseries$/, (_, q) => timeseries(select(q))],
      [/^\/admin\/api\/stats\/series$/, (_, q) => series(q)],
      [/^\/admin\/api\/stats\/performance$/, (_, q) => performance(q)],
      [/^\/admin\/api\/stats\/top\/(models|providers|teams|keys)$/, ([dimension], q) => { const s = select(q); return { dimension, window: s.window, items: top(s.list, dimension, Number(q.get("limit") ?? 10)) }; }],
      [/^\/admin\/api\/usage\/summary$/, (_, q) => {
        const s = select(q);
        const budgets = ["team", "org"].flatMap((level) => state.policies.budgets.filter((b) => b.level === level));
        return { scope: "all", window: s.window, summary: summary(s.list), budgets };
      }],
      [/^\/admin\/api\/usage\/timeseries$/, (_, q) => timeseries(select(q))],
      [/^\/admin\/api\/usage\/models$/, (_, q) => { const s = select(q); return { window: s.window, items: top(s.list, "models", Number(q.get("limit") ?? 10)) }; }],
      [/^\/admin\/api\/usage\/logs$/, (_, q) => {
        const s = select(q, (r) => LOG_FILTERS.every((f) => !q.get(f) || String(r[f]) === q.get(f)));
        return { scope: "all", ...page(newest(s.list), q, 50) };
      }],
      [/^\/admin\/api\/usage\/logs\/([^/]+)$/, ([id]) => {
        const requests = rows.filter((r) => r.request_id === id);
        if (!requests.length) throw new Refusal(404, `request ${id} not found`);
        return { request_id: id, requests, audit_events: state.audit.filter((a) => a.request_id === id), content_state: "none", content: null };
      }],
      [/^\/admin\/api\/audit$/, (_, q) => {
        const since = q.get("since") ? Date.parse(q.get("since")) : -Infinity, until = q.get("until") ? Date.parse(q.get("until")) : Infinity;
        return page(state.audit.filter((a) => ["actor", "action", "outcome", "target"].every((f) => !q.get(f) || a[f] === q.get(f)) && Date.parse(a.ts) >= since && Date.parse(a.ts) < until), q, 50);
      }],
      [/^\/v1\/models$/, () => load("/v1/models")],
    ];

    function handle(method, target, body = {}) {
      const url = new URL(target, "http://preview");
      const table = method === "GET" ? READS : WRITES.filter(([m]) => m === method).map((w) => w.slice(1));
      for (const [pattern, answer] of table) {
        const hit = pattern.exec(url.pathname);
        if (hit) return structuredClone(answer(hit.slice(1).map(decodeURIComponent), method === "GET" ? url.searchParams : body, url.searchParams));
      }
      if (method === "GET") {
        const known = load(canonical(url.pathname + url.search));
        if (known !== undefined) return known;
      }
      throw new Refusal(403, NOT_HERE);
    }

    // ---- the playground ----------------------------------------------------
    function complete(body, secret) {
      const m = model(body.model);
      if (!m) throw new Refusal(404, `model '${body.model}' not found`);
      const last = [...(body.messages ?? [])].reverse().find((x) => x.role === "user")?.content ?? "";
      const prompt = typeof last === "string" ? last : last.filter?.((p) => p.type === "text").map((p) => p.text).join(" ") ?? "";
      const known = data.answers.find((a) => new RegExp(a.match, "i").test(prompt));
      const text = known?.text[m.name] ?? `This is the live preview, so no model is running behind ${m.name}: this reply is a sample. Everything around it is the real console. Your request now shows up under Requests, and its tokens and cost count on the dashboard and against the team's budget. On your own gateway, the model you configured answers here.`;
      const tokensIn = Math.max(8, Math.round(JSON.stringify(body.messages ?? []).length / 4)), tokensOut = Math.round(text.length / 4);
      const sample = rows.find((r) => r.model === m.name);
      const pace = sample.upstream_ttfb_ms ?? 300;
      return {
        text, pace, id: uuid(),
        usage: { prompt_tokens: tokensIn, completion_tokens: tokensOut, total_tokens: tokensIn + tokensOut },
        /** Write the request to the log, as the gateway does once it has answered. */
        settle(id, latency, ttft) {
          const key = state.keys.find((k) => secret.startsWith(k.prefix)) ?? state.keys.find((k) => k.id === data.sampleKey) ?? state.keys[0];
          const cost = ((m.input_price ?? 0) * tokensIn + (m.output_price ?? 0) * tokensOut) / 1e6;
          rows.push({ ...sample, id: Math.max(...rows.slice(-1).map((r) => r.id), n) + 1, ts: nowIso(), request_id: id, api_key_id: key?.id ?? null, team_id: key?.team_id ?? null, user_id: key?.user_id ?? null, stream: !!body.stream, tokens_in: tokensIn, tokens_out: tokensOut, cost, latency_ms: latency, ttft_ms: body.stream ? ttft : null, session_id: null, agent: null });
          if (key) spend(key, cost);
        },
      };
    }
    return { handle, complete };
  }

  /** Parameters in one order, so a recorded path is found however it is asked. */
  function canonical(path) {
    const [pathname, query] = path.split("?");
    const q = [...new URLSearchParams(query)].filter(([k, v]) => !(k === "offset" && v === "0")).sort(([a], [b]) => (a < b ? -1 : 1));
    return pathname + (q.length ? "?" + new URLSearchParams(q) : "");
  }

  globalThis.einfachllmPreview = { createGateway, canonical, refused: [] };
  if (typeof document === "undefined") return; // build.mjs, checking the figures

  // ---- the page ------------------------------------------------------------
  const here = document.currentScript;
  const network = window.fetch.bind(window);
  const ready = network(here.dataset.recording).then((r) => {
    if (!r.ok) throw new Error(`live preview: ${r.status}`);
    return r.json();
  }).then((data) => createGateway(data));
  const wait = (ms, signal) => new Promise((resolve, reject) => {
    const abort = () => { clearTimeout(timer); reject(signal.reason); };
    const timer = setTimeout(() => { signal?.removeEventListener("abort", abort); resolve(); }, ms);
    signal?.addEventListener("abort", abort, { once: true });
  });
  const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

  async function chat(gateway, body, secret, signal) {
    const answer = gateway.complete(body, secret);
    const start = performance.now();
    const elapsed = () => Math.round(performance.now() - start);
    const headers = { "x-request-id": answer.id };
    await wait(answer.pace, signal);
    const head = { id: "chatcmpl-preview", created: Math.floor(Date.now() / 1000), model: body.model };
    if (!body.stream) {
      answer.settle(answer.id, elapsed(), null);
      return json({ ...head, object: "chat.completion", choices: [{ index: 0, message: { role: "assistant", content: answer.text }, finish_reason: "stop" }], usage: answer.usage }, 200, headers);
    }
    const encoder = new TextEncoder();
    const stream = new ReadableStream({
      async start(out) {
        const send = (choice, usage) => out.enqueue(encoder.encode(`data: ${JSON.stringify({ ...head, object: "chat.completion.chunk", choices: [{ index: 0, ...choice }], ...(usage ? { usage } : {}) })}\n\n`));
        const ttft = elapsed();
        try {
          for (const word of answer.text.split(/(?<= )/)) { send({ delta: { content: word }, finish_reason: null }); await wait(18, signal); }
          send({ delta: {}, finish_reason: "stop" }, answer.usage);
          out.enqueue(encoder.encode("data: [DONE]\n\n"));
          answer.settle(answer.id, elapsed(), ttft);
          out.close();
        } catch (e) { out.error(e); }
      },
    });
    return new Response(stream, { headers: { "content-type": "text/event-stream", ...headers } });
  }

  // Every fetch of the page is answered here; none is passed on.
  window.fetch = async (input, init) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    request.signal.throwIfAborted();
    try {
      const gateway = await ready;
      const text = request.method === "GET" ? "" : await request.text();
      const body = text ? JSON.parse(text) : {};
      if (url.pathname === "/v1/chat/completions") {
        return await chat(gateway, body, (request.headers.get("authorization") ?? "").replace(/^Bearer /, ""), request.signal);
      }
      return json(gateway.handle(request.method, url.pathname + url.search, body));
    } catch (e) {
      if (request.signal.aborted) throw request.signal.reason;
      if (!(e instanceof Refusal)) throw e;
      einfachllmPreview.refused.push(`${request.method} ${url.pathname}${url.search}`); // read by check.mjs
      return json({ error: { message: e.message, type: "preview_error" } }, e.status);
    }
  };

  // Downloads and OAuth are plain links to the gateway: there is none here.
  document.addEventListener("click", (event) => {
    const link = event.target.closest?.("a[href]");
    if (!link || !/^\/(admin|v1|mcp|docs)(\/|$)/.test(link.getAttribute("href"))) return;
    event.preventDefault();
    window.alert(NOT_HERE);
  }, true);

  // Opened on its own, outside the landing page's frame: say what it is.
  if (window.top === window) {
    document.addEventListener("DOMContentLoaded", () => {
      const note = document.createElement("div");
      note.textContent = "Live preview · example data · nothing leaves your browser";
      note.style.cssText = "position:fixed;right:12px;bottom:12px;z-index:50;padding:6px 12px;border-radius:999px;background:#0b1020;color:#fff;font:500 12px system-ui,sans-serif;opacity:.85;pointer-events:none";
      document.body.append(note);
    });
  }

  // The playground asks for a key once per tab; the preview brings its own.
  try { sessionStorage.setItem("einfachllm.playground_key", here.dataset.key); } catch { /* storage is optional */ }
})();
