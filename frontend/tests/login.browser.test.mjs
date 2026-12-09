// Run after npm run build. The login page against an isolated API fixture:
// the opt-in public model catalog beside the sign-in form, and the credential
// fields' contract — what each one is, how a 6-digit code is typed, and which
// factor a refusal blames.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { readFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = process.env.LOGIN_DIST ?? fileURLToPath(new URL("../dist/", import.meta.url));

const models = [
  { name: "mistral-large", kind: "model", description: "General chat, EU-hosted.", region: "eu", regions: ["eu"],
    context_length: 128000, max_output_tokens: 8192, capabilities: ["chat", "tools"] },
  { name: "local-embed", kind: "model", description: null, region: "local", regions: ["local"],
    context_length: 8192, max_output_tokens: null, capabilities: ["embeddings"] },
  { name: "smart", kind: "alias", description: "Routes to the best available chat model.", region: "mixed",
    regions: ["eu", "north_america"],
    context_length: null, max_output_tokens: null, capabilities: [] },
];

// Who serves what, as the catalog names it under access.login.show_providers.
const served = { "mistral-large": ["mistral"], "local-embed": ["ollama"], smart: ["mistral", "openai-us"] };
const providers = [
  { id: "mistral", region: "eu" },
  { id: "ollama", region: "local" },
  { id: "openai-us", region: "north_america" },
];

async function fixture(t, { catalog, showProviders = false, passwordLogin = true, masterKeyLogin = true, sso = false, masterTotp = true, master = "token" }) {
  const state = { reads: [], fail: false, logins: [], masterKeyLogin };
  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url, "http://localhost");
    state.reads.push(pathname);
    const json = (data, status = 200) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (pathname === "/admin/session") return json({ authenticated: false });
    if (pathname === "/admin/setup-status") {
      return json({ first_run: false, master_key_configured: true, sso_enabled: sso,
        password_login: passwordLogin, master_key_login: state.masterKeyLogin, webauthn_enabled: false, model_catalog: catalog,
        show_providers: catalog && showProviders });
    }
    if (pathname === "/admin/public/models") {
      if (!catalog) return res.writeHead(404).end();
      if (state.fail) return json({ error: { message: "unavailable" } }, 503);
      if (!showProviders) return json({ models, open_regions: ["local", "eu"] });
      return json({ models: models.map(m => ({ ...m, providers: served[m.name] })), open_regions: ["local", "eu"], providers });
    }
    if (pathname === "/admin/login" && req.method === "POST") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw || "{}");
      state.logins.push(body);
      // Mirrors session_api.rs: the key is checked first, then the code, and a
      // bad code and an already-used code answer identically — both 401 with
      // `totp_required`, which is why the page has to tell them apart itself.
      if (body.master_key !== master) {
        return json({ error: { message: "invalid master key", type: "authentication_error", request_id: "req-1" } }, 401);
      }
      if (masterTotp && !body.totp_code) {
        return json({ error: { message: "totp_required", type: "authentication_error", request_id: "req-1" } }, 401);
      }
      if (masterTotp && body.totp_code !== "123456") {
        return json({ error: { message: "totp_required", type: "authentication_error", request_id: "req-1" } }, 401);
      }
      if (!masterTotp && body.totp_code) {
        return json({ error: { message: "totp_required", type: "authentication_error", request_id: "req-1" } }, 401);
      }
      return json({ authenticated: true, kind: "master", user_id: null, role: null,
        teams: [], team_roles: {}, permissions: {} });
    }
    // Passkeys are off in these fixtures; the client still probes support at
    // mount, which would otherwise 500 into the console.
    if (pathname === "/admin/login/webauthn/options" && req.method === "POST") {
      return json({ error: { message: "webauthn is not configured", type: "invalid_request_error" } }, 400);
    }
    if (pathname.startsWith("/admin/")) {
      if (!pathname.startsWith("/admin/app")) return json({ error: { message: "unexpected" } }, 500);
    }
    const relative = pathname.startsWith("/admin/app/assets/") ? pathname.slice("/admin/app/".length) : "index.html";
    const path = resolve(dist, relative);
    if (!path.startsWith(resolve(dist) + "/")) return res.writeHead(403).end();
    try {
      res.setHeader("Content-Type", { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" }[extname(path)] ?? "application/octet-stream");
      res.end(await readFile(path));
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise(done => server.listen(0, "127.0.0.1", done));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "en-US" });
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const open = () => page.goto(`http://127.0.0.1:${server.address().port}/admin/app/`);
  // Every code the the page put on the wire, for asserting what was *not* sent.
  const sent = [];
  page.on("request", r => {
    if (r.url().endsWith("/admin/login") && r.method() === "POST") {
      const b = r.postDataJSON();
      sent.push(b?.totp_code === undefined ? "<none>" : b.totp_code);
    }
  });
  return { page, open, state, errors, sent };
}

async function screenshot(page, name) {
  if (!process.env.LOGIN_SCREENSHOTS) return;
  await mkdir(process.env.LOGIN_SCREENSHOTS, { recursive: true });
  await page.screenshot({ path: resolve(process.env.LOGIN_SCREENSHOTS, `${name}.png`), fullPage: true, animations: "disabled" });
}

// Playwright's toHaveAttribute/toBeDisabled need @playwright/test, which the
// browser suites deliberately do not pull in; these read the same facts.
async function expectAttr(locator, name, test) {
  const value = await locator.getAttribute(name);
  assert.ok(test(value), `expected ${name} to satisfy the predicate, got ${JSON.stringify(value)}`);
}

async function expectDisabled(button, disabled) {
  await button.waitFor();
  const actual = await button.isDisabled();
  assert.equal(actual, disabled, `expected disabled=${disabled}, got ${actual}`);
}

// The code field is reachable by its accessible name — that is the point of the
// label, so the tests read it the way a screen reader does.
const codeField = page => page.getByRole("textbox", { name: "Authentication code" });

async function expectCodeField(page) {
  const code = codeField(page);
  await code.waitFor();
  return code;
}

// A field's label, read through the control rather than by its text: "Password"
// is also the name of the method tab, so a bare getByText is ambiguous.
async function labelOf(locator) {
  const id = await locator.getAttribute("id");
  assert.ok(id, "the field has no id to point a label at");
  const label = locator.page().locator(`label[for="${id}"]`);
  assert.equal(await label.count(), 1, `the field has ${await label.count()} labels`);
  return (await label.textContent()).trim();
}

const labelFor = (page, placeholder) => labelOf(page.getByPlaceholder(placeholder, { exact: true }));

// The boxes are aria-hidden decoration — one input carries the field's state, so
// they must not read as six controls to a screen reader or as a credential group
// to a password manager — hence attributes rather than roles.
const boxes = page => page.locator("form span[data-box]");
const boxText = async page => (await boxes(page).allTextContents()).join("|");
// The cursor: which box the next keystroke lands in. Read from the attribute the
// component sets, never from a class name a Tailwind change would break.
const cursorBox = page => boxes(page).evaluateAll(els => els.findIndex(e => e.hasAttribute("data-cursor")));

async function toMasterKeyAndWaitForCode(f) {
  await f.page.getByRole("button", { name: "Master key", exact: true }).click();
  await f.page.getByPlaceholder("master key", { exact: true }).fill("token");
  await f.page.getByRole("button", { name: "Sign in", exact: true }).click();
  return expectCodeField(f.page);
}

// Focus without moving the cursor: clicking the field lands the cursor on the
// box under the pointer, which is the right thing for a click and the wrong
// thing for "just give the field focus so the cursor is drawn".
// The paste is dispatched as the event itself — the one Playwright gives
// faithfully. Its keyboard simulation is not usable here: press("Control+v")
// writes the clipboard into the input *before* it dispatches the paste (observed
// as a value write ahead of the event), which no page handler can undo and no
// real browser does — a genuine paste fires `paste` first.
async function pasteInto(_f, code, text) {
  await code.evaluate((el, x) => {
    const dt = new DataTransfer();
    dt.setData("text", x);
    el.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
  }, text);
  await new Promise(r => setTimeout(r, 80));
}

async function focusCode(f, code) {
  await code.focus();
  await code.waitFor();
}

// ---------------------------------------------------------------------------

test("without the option the login page is the form alone and never asks for the catalog", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  await f.page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
  assert.equal(await f.page.getByRole("heading", { name: "Models served by this gateway" }).count(), 0);
  assert.ok(!f.state.reads.includes("/admin/public/models"));
  assert.deepEqual(f.errors, []);
});

// The backdrop is decoration: hidden from assistive tech, never catching a
// click, painted in the live theme, and absent where the catalog already
// fills the page.
test("the form stands on a decorative request-flow backdrop that never takes input", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const backdrop = f.page.getByTestId("login-backdrop");
  await backdrop.waitFor();
  await expectAttr(backdrop, "aria-hidden", v => v === "true");
  assert.equal(await backdrop.evaluate(el => getComputedStyle(el).pointerEvents), "none");
  // It actually paints: some pixel is not transparent.
  await f.page.waitForTimeout(300);
  const painted = await backdrop.evaluate(el => {
    const d = el.getContext("2d").getImageData(0, 0, el.width, el.height).data;
    for (let i = 3; i < d.length; i += 4) if (d[i] > 0) return true;
    return false;
  });
  assert.ok(painted, "the backdrop drew nothing");
  // The form above it is still the thing you click.
  const field = f.page.getByRole("textbox", { name: "Username" });
  await field.click();
  assert.ok(await field.evaluate(el => el === document.activeElement));
  await f.page.setViewportSize({ width: 390, height: 844 });
  const overflow = await f.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, `horizontal overflow ${overflow}px`);
  assert.deepEqual(f.errors, []);
  await screenshot(f.page, "login-backdrop-narrow");
});

test("the catalog view has no backdrop", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: true });
  await f.open();
  await f.page.getByText("mistral-large", { exact: true }).waitFor();
  assert.equal(await f.page.getByTestId("login-backdrop").count(), 0);
});

test("with the option the served models are presented beside the form, without prices", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: true });
  await f.open();
  await f.page.getByRole("heading", { name: "Models served by this gateway" }).waitFor();
  await f.page.getByText("3 models · served from 3 regions", { exact: true }).waitFor();
  // The figures above the cards: models, regions, aliases, widest window.
  for (const label of ["models", "regions", "routed aliases", "largest context window"]) {
    await f.page.locator("dt").getByText(label, { exact: true }).waitFor();
  }
  for (const name of ["mistral-large", "local-embed", "smart"]) {
    await f.page.getByText(name, { exact: true }).waitFor();
  }
  // The specification reads at a glance; regions are badged.
  await f.page.locator("li").getByText("128k", { exact: true }).waitFor();
  await f.page.getByText("8.2k", { exact: true }).first().waitFor();
  await f.page.locator("li").getByText("Several regions", { exact: true }).waitFor();
  await f.page.locator("li").getByText("Europe", { exact: true }).waitFor();
  await f.page.getByText("tools", { exact: true }).waitFor();
  // Never a price, even as a currency sign.
  assert.equal(await f.page.getByText(/€|\$|price/i).count(), 0);
  // The way in stays usable next to the catalog.
  await f.page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
  await screenshot(f.page, "login-catalog");
  assert.deepEqual(f.errors, []);
});

// The map above the catalog: continents from the models' regions, open as
// the deployment default says, and a continent narrows the list below.
test("the catalog has a world map whose continents filter the models", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: true });
  await f.open();
  const map = f.page.locator("[data-login-map]");
  await map.waitFor();
  const chips = map.getByRole("group", { name: "Continents" });
  const chip = name => chips.getByRole("button", { name: new RegExp(`^${name} \\d+$`) });
  assert.equal(await chip("World").getAttribute("aria-pressed"), "true");
  assert.equal(await chip("Europe").innerText().then(s => s.replace(/\s+/g, " ")), "Europe 2");
  assert.equal(await chip("North America").innerText().then(s => s.replace(/\s+/g, " ")), "North America 1");
  assert.equal(await chip("Asia").innerText().then(s => s.replace(/\s+/g, " ")), "Asia 0");
  await map.getByRole("img", { name: /World map of where this gateway's models run/ }).waitFor();
  // It paints.
  await f.page.waitForTimeout(300);
  const painted = await map.locator("canvas").evaluate(el => {
    const d = el.getContext("2d").getImageData(0, 0, el.width, el.height).data;
    for (let i = 3; i < d.length; i += 4) if (d[i] > 0) return true;
    return false;
  });
  assert.ok(painted, "the map drew nothing");
  // A continent narrows the catalog; picking it again, or Show all, resets.
  await chip("North America").click();
  assert.equal(await chip("North America").getAttribute("aria-pressed"), "true");
  await f.page.getByText("Running in North America", { exact: true }).waitFor();
  await f.page.locator("code").getByText("smart", { exact: true }).waitFor();
  assert.equal(await f.page.locator("code").getByText("mistral-large", { exact: true }).count(), 0);
  await f.page.getByRole("button", { name: "Show all", exact: true }).click();
  assert.equal(await chip("World").getAttribute("aria-pressed"), "true");
  await f.page.locator("code").getByText("mistral-large", { exact: true }).waitFor();
  await chip("Asia").click();
  await f.page.getByText("No model runs here.", { exact: true }).waitFor();
  await chip("Asia").click();
  await f.page.locator("code").getByText("local-embed", { exact: true }).waitFor();
  // Without the second option nothing names a provider.
  assert.equal(await f.page.locator("dt").getByText("providers", { exact: true }).count(), 0);
  await screenshot(f.page, "login-map");
  assert.deepEqual(f.errors, []);
});

test("with providers shown each model names its providers", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: true, showProviders: true });
  await f.open();
  await f.page.locator("[data-login-map]").waitFor();
  const smart = f.page.locator("li").filter({ has: f.page.locator("code").getByText("smart", { exact: true }) });
  await smart.locator("dd").getByText("mistral, openai-us", { exact: true }).waitFor();
  // A screenshot after the intro, so the routes are drawn.
  if (process.env.LOGIN_SCREENSHOTS) await f.page.waitForTimeout(2000);
  await screenshot(f.page, "login-map-providers");
  assert.deepEqual(f.errors, []);
});

test("a failed catalog read leaves the login page as it would be without it", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: true });
  f.state.fail = true;
  await f.open();
  await f.page.getByRole("button", { name: "Sign in", exact: true }).waitFor();
  await f.page.waitForResponse(r => r.url().endsWith("/admin/public/models")).catch(() => {});
  await f.page.getByText("mistral-large", { exact: true }).waitFor({ state: "detached", timeout: 2_000 }).catch(() => {});
  assert.equal(await f.page.getByText("mistral-large", { exact: true }).count(), 0);
  await f.page.getByPlaceholder("username").waitFor();
  // Not the catalog layout with an empty column: the form is centred.
  const box = await f.page.getByRole("button", { name: "Sign in", exact: true }).boundingBox();
  assert.ok(Math.abs(box.x + box.width / 2 - 720) < 4, `form centre at ${box.x + box.width / 2}`);
  assert.deepEqual(f.errors, []);
});

test("on a narrow screen the form comes first", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: true });
  await f.page.setViewportSize({ width: 390, height: 844 });
  await f.open();
  await f.page.getByText("mistral-large", { exact: true }).waitFor();
  const form = await f.page.getByRole("button", { name: "Sign in", exact: true }).boundingBox();
  const catalog = await f.page.getByRole("heading", { name: "Models served by this gateway" }).boundingBox();
  assert.ok(form.y < catalog.y, `form at ${form.y}, catalog at ${catalog.y}`);
  const overflow = await f.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 0, `horizontal overflow ${overflow}px`);
  await screenshot(f.page, "login-catalog-narrow");
});

test("with password login off the username/password form is gone", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false, passwordLogin: false, sso: true });
  await f.open();
  await f.page.getByRole("link", { name: "Sign in with your organization" }).waitFor();
  assert.equal(await f.page.getByPlaceholder("username").count(), 0);
  // The remaining local method, the master key, is preselected.
  await f.page.getByPlaceholder("master key", { exact: true }).waitFor();
  assert.deepEqual(f.errors, []);
});

test("a method switched off while the page is open is not left selected", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  await f.page.getByRole("button", { name: "Master key", exact: true }).click();
  await f.page.getByPlaceholder("master key", { exact: true }).waitFor();
  // The operator turns master-key login off; the page refetches its options
  // (here on reconnect) while still showing the master-key form.
  f.state.masterKeyLogin = false;
  const reads = f.state.reads.filter(p => p === "/admin/setup-status").length;
  await f.page.context().setOffline(true);
  await f.page.context().setOffline(false);
  await f.page.waitForFunction(() => !document.querySelector('input[placeholder="master key"]'));
  assert.ok(f.state.reads.filter(p => p === "/admin/setup-status").length > reads);
  await f.page.getByPlaceholder("username").waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Master key", exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});

test("with every local method off only the SSO button remains", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false, passwordLogin: false, masterKeyLogin: false, sso: true });
  await f.open();
  await f.page.getByRole("link", { name: "Sign in with your organization" }).waitFor();
  assert.equal(await f.page.getByRole("button", { name: "Sign in", exact: true }).count(), 0);
  assert.equal(await f.page.getByText("or sign in locally", { exact: true }).count(), 0);
  assert.deepEqual(f.errors, []);
});

test("API keys are never offered as a login", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  await f.page.getByPlaceholder("username").waitFor();
  for (const name of ["Password", "Master key"]) {
    await f.page.getByRole("button", { name, exact: true }).waitFor();
  }
  assert.equal(await f.page.getByRole("button", { name: "API key", exact: true }).count(), 0);
  assert.equal(await f.page.getByPlaceholder("ein_…").count(), 0);
  assert.deepEqual(f.errors, []);
});

test("a master key with enrolled TOTP asks for the code instead of a bad key", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  // The 401 carries the TOTP marker plus a request id; the page must offer the
  // code field rather than claim the key was wrong.
  await f.page.getByText("Enter the 6-digit code from your authenticator app.").waitFor();
  assert.equal(await f.page.getByText("Invalid master key.", { exact: true }).count(), 0);
  assert.equal(f.state.logins[0].master_key, "token");
  const submitted = f.page.waitForResponse(r => {
    if (!r.url().endsWith("/admin/login")) return false;
    return r.request().postDataJSON()?.totp_code === "123456";
  });
  await code.fill("123456");
  await f.page.getByRole("button", { name: "Sign in", exact: true }).click();
  await submitted;
  assert.deepEqual(f.errors, []);
});

test("every credential field says what it is", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  // Real <label for=…>, clickable and read out — not a placeholder that
  // disappears the moment the operator types.
  assert.equal(await labelFor(f.page, "username"), "Username");
  assert.equal(await labelFor(f.page, "password"), "Password");
  await f.page.getByRole("button", { name: "Master key", exact: true }).click();
  assert.equal(await labelFor(f.page, "master key"), "Master key");
  assert.equal(await f.page.getByPlaceholder("master key", { exact: true }).getAttribute("type"), "password");
  assert.deepEqual(f.errors, []);
});

test("the master key never becomes a browser-saved password", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  await f.page.getByRole("button", { name: "Master key", exact: true }).click();
  const field = f.page.getByPlaceholder("master key", { exact: true });
  // A deployment secret is not a browser credential. The field must opt out of
  // the password machinery — and must not use `new-password`, which on a login
  // page flags the value as a credential Chrome should offer to save, the
  // opposite of the intent. `off` is the honest opt-out (Chrome ignores it for
  // autofill on type=password; the reveal glyph is browser chrome no token
  // removes — see NO_PASSWORD_MANAGER).
  await expectAttr(field, "autocomplete", v => v === "off");
  assert.equal(await field.getAttribute("type"), "password");
  assert.deepEqual(f.errors, []);
});

test("the code arrives as six boxes, numeric, one-time-code", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  // One input, so nothing that reads as a credential group for a password
  // manager; the six boxes are its picture.
  await expectAttr(code, "inputmode", v => v === "numeric");
  await expectAttr(code, "autocomplete", v => v === "one-time-code");
  await expectAttr(code, "maxlength", v => v === "6");
  assert.equal(await f.page.getByRole("textbox").count(), 2, "the code must not be a run of separate inputs");
  assert.equal(await boxes(f.page).count(), 6);
  const boxFont = await boxes(f.page).first().evaluate(el => getComputedStyle(el).fontFamily);
  assert.match(boxFont, /mono/i, `the code boxes should be monospace, got ${boxFont}`);
  assert.equal(await cursorBox(f.page), 0, "the field opens with the cursor on the first box");
  // A label for the code as well: the two fields were indistinguishable before.
  assert.equal(await labelOf(code), "Authentication code");
  await screenshot(f.page, "login-totp-boxes");
  assert.deepEqual(f.errors, []);
});

test("typing fills the boxes left to right and refuses a seventh digit", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  await focusCode(f, code);
  await f.page.keyboard.type("123456", { delay: 8 });
  assert.equal(await code.inputValue(), "123456");
  assert.equal(await boxText(f.page), "1|2|3|4|5|6");
  assert.equal(await cursorBox(f.page), 5, "a full code shows the cursor on its last digit");
  // A code is six digits; anything more is refused rather than displacing one.
  await f.page.keyboard.type("7");
  assert.equal(await code.inputValue(), "123456");
  await screenshot(f.page, "login-totp-filled");
  assert.deepEqual(f.errors, []);
});

test("the cursor follows the keyboard and the next digit lands where it points", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  await focusCode(f, code);
  await f.page.keyboard.type("123456");
  await f.page.keyboard.press("ArrowLeft");
  assert.equal(await cursorBox(f.page), 5, "from behind the last digit, ArrowLeft steps onto it");
  await f.page.keyboard.press("ArrowLeft");
  assert.equal(await cursorBox(f.page), 4, "ArrowLeft steps the cursor one box at a time");
  // On a full code the digit under the cursor is overwritten: pushing a digit
  // out of the sixth box would silently drop the end of the code.
  await f.page.keyboard.type("9");
  assert.equal(await code.inputValue(), "123496", "typing on a full code overwrites the digit under the cursor");
  assert.equal(await boxText(f.page), "1|2|3|4|9|6");
  await f.page.keyboard.press("Home");
  assert.equal(await cursorBox(f.page), 0, "Home goes to the first box");
  await f.page.keyboard.type("0");
  assert.equal(await code.inputValue(), "023496");
  await f.page.keyboard.press("End");
  assert.equal(await cursorBox(f.page), 5, "End goes to the last digit");
  assert.deepEqual(f.errors, []);
});

test("Backspace deletes the digit before the cursor and the code shifts up", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  await focusCode(f, code);
  await f.page.keyboard.type("123456");
  // Room to insert, so deletion compacts: a code with a hole in the middle is
  // not a code, and otpValue-style gaps would show digits the gateway never
  // receives.
  await f.page.keyboard.press("ArrowLeft");
  await f.page.keyboard.press("Backspace");
  assert.equal(await code.inputValue(), "12346");
  assert.equal(await boxText(f.page), "1|2|3|4|6|", "no box is left standing empty in the middle");
  await f.page.keyboard.press("ArrowLeft");
  await f.page.keyboard.press("ArrowLeft");
  await f.page.keyboard.type("9");
  assert.equal(await code.inputValue(), "129346", "with room to spare, a digit inserts at the cursor");
  assert.deepEqual(f.errors, []);
});

test("the cursor follows the pointer, so clicking a box means typing in that box", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  await focusCode(f, code);
  await f.page.keyboard.type("123456");
  const b = await boxes(f.page).nth(1).boundingBox();
  await f.page.mouse.click(b.x + b.width / 2, b.y + b.height / 2);
  assert.equal(await cursorBox(f.page), 1, "the click selects the box it landed in");
  await f.page.keyboard.type("7");
  assert.equal(await code.inputValue(), "173456", "and the digit lands in that box");
  assert.deepEqual(f.errors, []);
});

test("a paste fills the code, and what the field cannot use never lands in it", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  // The paste is dispatched as the event itself — the one Playwright gives
  // faithfully. Its keyboard simulation is not usable here: `press("Control+v")`
  // writes the clipboard into the input *before* it dispatches the paste event
  // (observed: VALUE_SET ahead of the paste), which no page handler can undo and
  // which no real browser does — a genuine paste fires `paste` first.
  const paste = text => pasteInto(f, code, text);
  // Authenticator apps hand over a code, often with decoration around it.
  await paste(" 12-34-56 ");
  assert.equal(await code.inputValue(), "123456");
  assert.equal(await boxText(f.page), "1|2|3|4|5|6");
  await focusCode(f, code);
  assert.equal(await cursorBox(f.page), 5, "the cursor sits after the pasted code, shown on its last digit");
  assert.equal(
    await boxes(f.page).nth(5).getAttribute("data-cursor"),
    "after",
    "and says so: the next digit extends the code rather than overwriting",
  );
  await f.page.evaluate(() => document.activeElement?.blur());
  // A clipboard with no digit in it is refused outright: nothing this field
  // cannot use may be left standing in a box. (Note "hunter2" is *not* that
  // case — it contains a 2, so it legitimately yields the one-digit code "2";
  // use a string with no digit at all to test the refusal.)
  await paste("hunter-uh");
  assert.deepEqual(await boxes(f.page).allTextContents(), ["", "", "", "", "", ""], "a digitless clipboard leaves the boxes empty");
  assert.equal(await code.inputValue(), "", "and the element agrees");
  // A clipboard whose only content is decoration is likewise empty.
  await paste("  --  ");
  assert.equal(await code.inputValue(), "", "decoration alone is not a code");
  // Digits among letters are kept — an operator copying "Code: 987654" from an
  // email gets the code, not a refusal.
  await paste("Code: 987654");
  assert.equal(await code.inputValue(), "987654");
  assert.equal(await boxText(f.page), "9|8|7|6|5|4");
  // Too many digits: truncated to the field rather than scrolling the code
  // along, so what is visible is what will be sent.
  await paste("123456789");
  assert.equal(await code.inputValue(), "123456");
  assert.equal(await boxText(f.page), "1|2|3|4|5|6");
  assert.deepEqual(f.errors, []);
});

test("a partial code cannot be submitted and a refused code blames the code", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  const code = await toMasterKeyAndWaitForCode(f);
  const signIn = f.page.getByRole("button", { name: "Sign in", exact: true });
  await focusCode(f, code);
  // Five digits is never a TOTP, so it must not spend a gateway attempt.
  await f.page.keyboard.type("12345");
  await expectDisabled(signIn, true);
  // The button is disabled, so there is no click to make. On the wire: the
  // first master-key attempt legitimately carries no code at all ("<none>"),
  // which is what made the page ask for one — the point is that the half-typed
  // "12345" is nowhere in what was sent.
  assert.deepEqual(f.sent.filter(c => c === "12345"), [], "a five-digit code is never sent");
  await f.page.keyboard.type("6");
  await expectDisabled(signIn, false);
  // Wrong code: the gateway answers with the same 401 as a wrong key, so the
  // page still has to blame the code and only the code.
  await f.page.keyboard.press("End");
  for (let i = 0; i < 6; i++) await f.page.keyboard.press("Backspace");
  await f.page.keyboard.type("000000");
  await signIn.click();
  await f.page.getByText(/not accepted/i).waitFor();
  assert.equal(await f.page.getByText("Invalid master key.", { exact: true }).count(), 0);
  assert.equal(await f.page.locator("form span[data-box].border-red-500").count(), 6, "all six boxes read as refused");
  assert.equal(await f.page.getByPlaceholder("master key", { exact: true }).getAttribute("aria-invalid"), null, "the key field stays out of it");
  // The line sits under the code, not under the button: below "Sign in" it
  // would be read against whichever field the eye last landed on.
  const geo = await f.page.evaluate(() => {
    const box = s => {
      const el = document.querySelector(s);
      if (!el) throw new Error(`missing ${s}`);
      return el.getBoundingClientRect();
    };
    const codeBoxes = [...document.querySelectorAll("form span[data-box]")];
    if (codeBoxes.length !== 6) throw new Error(`expected 6 code boxes in the form, found ${codeBoxes.length}`);
    const rects = codeBoxes.map(el => el.getBoundingClientRect());
    if (rects.some(r => !Number.isFinite(r.bottom) || r.bottom === 0)) {
      throw new Error(`code boxes have no layout: ${JSON.stringify(rects.map(r => [r.top, r.bottom]))}`);
    }
    return {
      error: box("#login-totp-error").top,
      code: Math.max(...rects.map(r => r.bottom)),
      button: box("button[type=submit]").top,
    };
  });
  assert.ok(geo.error > geo.code, `error ${geo.error} should follow the code field at ${geo.code}`);
  assert.ok(geo.error < geo.button, `error ${geo.error} should stay above the button at ${geo.button}`);
  await screenshot(f.page, "login-totp-rejected");
  // Retyping clears the complaint — an operator who has replaced the code must
  // not still be told about the one they removed. Assert the state first, so a
  // vacuous "nothing happened" cannot pass as cleared.
  assert.equal(await f.page.locator("form span[data-box].border-red-500").count(), 6, "the refusal is up before it is cleared");
  // Fully controlled: the field clears when the caller clears it (that is what
  // the login page does on a mode switch), which a DOM-level fill cannot do.
  // Cleared through the same event a paste uses — the field is fully controlled,
  // so it empties when the code it was handed empties; a DOM-level fill() writes
  // the element without telling React and would show a stale field.
  await pasteInto(f, code, "");
  assert.equal(await code.inputValue(), "", "the field is empty");
  assert.equal(await f.page.locator("form span[data-box].border-red-500").count(), 0, "editing the code clears the refusal");
  await focusCode(f, code);
  await f.page.keyboard.type("123456");
  const submitted = f.page.waitForResponse(r => {
    if (!r.url().endsWith("/admin/login")) return false;
    return r.request().postDataJSON()?.totp_code === "123456";
  });
  await signIn.click();
  await submitted;
  assert.deepEqual(f.errors, []);
});

test("a wrong key is blamed on the key, not the code", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  await f.page.getByRole("button", { name: "Master key", exact: true }).click();
  await f.page.getByPlaceholder("master key", { exact: true }).fill("wrong-key");
  await f.page.getByRole("button", { name: "Sign in", exact: true }).click();
  await f.page.getByText("Invalid master key.", { exact: true }).waitFor();
  // No code row appears for a key the gateway never accepted, and the refusal
  // sits under the key field.
  assert.equal(await codeField(f.page).count(), 0);
  assert.equal(await f.page.locator("#login-master-error").count(), 1);
  assert.deepEqual(f.errors, []);
});

test("a wrong password is blamed on the password, not the key or a code", { timeout: 30_000 }, async t => {
  const f = await fixture(t, { catalog: false });
  await f.open();
  await f.page.getByPlaceholder("username", { exact: true }).fill("admin");
  await f.page.getByPlaceholder("password", { exact: true }).fill("wrongpw123456");
  await f.page.getByRole("button", { name: "Sign in", exact: true }).click();
  // The message is the username-or-password one, rendered under the password
  // field specifically (the username field carries no error of its own).
  await f.page.getByText("Invalid username or password.", { exact: true }).waitFor();
  assert.equal(await f.page.locator("#login-password-error").count(), 1);
  assert.equal(await f.page.locator("#login-master-error").count(), 0);
  assert.equal(await codeField(f.page).count(), 0, "no code row for a first-factor failure");
  assert.equal(
    await f.page.getByPlaceholder("password", { exact: true }).getAttribute("aria-invalid"),
    "true",
  );
  assert.deepEqual(f.errors, []);
});
