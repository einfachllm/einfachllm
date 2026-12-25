// Real gateway + built SPA; only the upstream model server is a local fake.
// Build Rust and frontend first, then run: node frontend/tests/setup.integration.test.mjs
// EINFACHLLM_TEST_BINARY can select a release binary instead of target/debug.
import assert from "node:assert/strict";
import { test } from "node:test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:http";
import { createServer as createListener } from "node:net";
import { mkdtemp, mkdir, readFile, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";

const root = fileURLToPath(new URL("../../", import.meta.url));
const binary = resolve(process.env.EINFACHLLM_TEST_BINARY ?? join(root, "rust/dataplane/target/debug/einfachllm"));
const dist = resolve(process.env.SETUP_DIST ?? join(root, "frontend/dist"));

test("real first-run setup connects a provider and completes an application request", { timeout: 90_000 }, async t => {
  const scratch = await mkdtemp(join(tmpdir(), "einfachllm-setup-integration-"));
  let child;
  let browser;
  let upstream;
  t.after(async () => {
    await browser?.close();
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill("SIGTERM");
      const timeout = setTimeout(() => child.kill("SIGKILL"), 10_000);
      await exited;
      clearTimeout(timeout);
    }
    if (upstream?.listening) await new Promise(resolve => upstream.close(resolve));
    await rm(scratch, { recursive: true, force: true });
  });
  const providerKey = "integration-only-upstream-credential";
  const upstreamRequests = [];
  upstream = createServer(async (req, res) => {
    const body = [];
    for await (const chunk of req) body.push(chunk);
    const text = Buffer.concat(body).toString();
    upstreamRequests.push({ path: req.url, authorized: req.headers.authorization === `Bearer ${providerKey}`, body: text ? JSON.parse(text) : null });
    res.setHeader("content-type", "application/json");
    if (req.headers.authorization !== `Bearer ${providerKey}`) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: { message: "Fixture credential rejected" } }));
    } else if (req.url === "/v1/models") {
      res.end(JSON.stringify({ object: "list", data: [{ id: "fixture-chat", object: "model", owned_by: "local-fixture" }] }));
    } else if (req.url === "/v1/chat/completions") {
      res.end(JSON.stringify({ id: "fixture-completion", object: "chat.completion", model: "fixture-chat", choices: [{ index: 0, message: { role: "assistant", content: "Hello through the real gateway." }, finish_reason: "stop" }], usage: { prompt_tokens: 8, completion_tokens: 6, total_tokens: 14 } }));
    } else {
      res.writeHead(404);
      res.end(JSON.stringify({ error: { message: "Unexpected fixture path" } }));
    }
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const providerUrl = `http://127.0.0.1:${upstream.address().port}`;
  const listener = createListener();
  listener.listen(0, "127.0.0.1");
  await once(listener, "listening");
  const port = listener.address().port;
  await new Promise(resolve => listener.close(resolve));
  const origin = `http://127.0.0.1:${port}`;
  const data = join(scratch, "data");
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (name.startsWith("EINFACHLLM_") || ["DATABASE_URL", "MISTRAL_API_KEY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"].includes(name)) delete env[name];
  }
  env.EINFACHLLM_SPA_DIR = dist;
  env.NO_PROXY = "127.0.0.1,localhost";
  child = spawn(binary, ["serve", "--no-browser", "--data-dir", data, "--port", String(port)], { cwd: scratch, env, stdio: "ignore" });
  let launchError;
  child.on("error", error => { launchError = error; });
  let ready = false;
  for (let attempt = 0; attempt < 200; attempt++) {
    if (launchError) throw launchError;
    assert.equal(child.exitCode, null, "Gateway exited during startup");
    const health = await fetch(`${origin}/health`, { signal: AbortSignal.timeout(1000) }).catch(() => null);
    if (health?.ok) { ready = true; break; }
    await delay(100);
  }
  assert.ok(ready, "Real gateway must become healthy");
  const masterKey = (await readFile(join(data, "master-key"), "utf8")).trim();
  browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 }, locale: "en-US" });
  page.setDefaultTimeout(15_000);
  const browserErrors = [];
  const externalRequests = [];
  const inferenceRequests = [];
  page.on("pageerror", error => browserErrors.push(error.message));
  await page.route("**/*", async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) { externalRequests.push(url.origin); return route.abort(); }
    if (url.pathname === "/v1/chat/completions") inferenceRequests.push(await request.allHeaders());
    return route.continue();
  });
  await page.goto(`${origin}/admin/app/setup`);
  await page.getByRole("button", { name: "Master key", exact: true }).click();
  // Do not put the generated credential in Playwright's fill-action error log.
  await page.getByPlaceholder("master key", { exact: true }).evaluate((input, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, masterKey);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("heading", { name: "Provider", exact: true }).waitFor();
  await page.getByRole("group", { name: "Who uses this gateway?" }).getByRole("button", { name: /^Team/ }).click();
  await page.locator('button[aria-pressed="true"]').getByText("Team", { exact: true }).waitFor();
  await page.getByRole("combobox", { name: "Existing provider", exact: true }).selectOption("__new");
  await page.getByRole("combobox", { name: "Provider type", exact: true }).selectOption("custom");
  await page.getByLabel("Provider ID", { exact: true }).fill("integration-provider");
  await page.getByLabel("Provider URL (without /v1)", { exact: true }).fill(providerUrl);
  await page.getByRole("combobox", { name: "Provider location", exact: true }).selectOption("eu");
  await page.getByLabel("Provider API key (optional for local runtimes)", { exact: true }).fill(providerKey);
  await page.getByRole("button", { name: "Save provider and continue", exact: true }).click();
  await page.getByRole("heading", { name: "Model", exact: true }).waitFor();
  await page.getByRole("button", { name: "Check connection and discover models", exact: true }).click();
  await page.getByText("Choose a listed model or enter an upstream model name below.", { exact: false }).waitFor();
  assert.ok(upstreamRequests.some(request => request.path === "/v1/models" && request.authorized));
  await page.getByLabel("Upstream model name", { exact: true }).fill("fixture-chat");
  await page.getByLabel("Gateway model name", { exact: true }).fill("integration-chat");
  await page.getByLabel("Input price per 1M tokens (optional)", { exact: true }).fill("0.15");
  await page.getByLabel("Output price per 1M tokens (optional)", { exact: true }).fill("0.60");
  await page.getByRole("button", { name: "Save model and continue", exact: true }).click();
  await page.getByRole("heading", { name: "Application access", exact: true }).waitFor();
  const minted = page.waitForResponse(response => response.url() === `${origin}/admin/keys` && response.request().method() === "POST");
  await page.getByRole("button", { name: "Create application key", exact: true }).click();
  const keyResponse = await minted;
  assert.equal(keyResponse.status(), 200);
  const { key: applicationKey } = await keyResponse.json();
  assert.ok(applicationKey?.startsWith("ein_"));
  await page.getByRole("button", { name: "Next →", exact: true }).click();
  assert.equal(inferenceRequests.length, 0, "Inference requires explicit user action");
  await page.getByRole("button", { name: "Send test request", exact: true }).click();
  await page.getByText("Your application connection works.", { exact: true }).waitFor();
  await page.getByText("Hello through the real gateway.", { exact: true }).waitFor();
  assert.equal(inferenceRequests.length, 1);
  assert.ok(inferenceRequests[0].authorization === `Bearer ${applicationKey}`, "Inference must use the application key");
  assert.ok(!inferenceRequests[0].cookie, "Inference must omit the admin cookie");
  const completed = upstreamRequests.filter(request => request.path === "/v1/chat/completions");
  assert.equal(completed.length, 1);
  assert.ok(completed[0].authorized, "Gateway must resolve the saved provider credential");
  assert.equal(completed[0].body.model, "fixture-chat");
  const config = await readFile(join(data, "config/einfachllm.yaml"), "utf8");
  assert.ok(!config.includes("integration-provider"), "Bootstrap YAML must not be rewritten by live edits");
  const metadata = await fetch(`${origin}/admin/api/config/export`, { headers: { Authorization: `Bearer ${masterKey}` } }).then(r => r.json());
  const document = JSON.parse(metadata.content);
  assert.deepEqual(document.access.admin_ui.hidden_pages, ["compliance", "hardware", "orgs"]);
  const provider = document.routing.providers.find(p => p.id === "integration-provider");
  assert.ok(provider.api_key.startsWith("${local:"), "Database provider record must hold the secret reference");
  assert.ok(!metadata.content.includes(providerKey), "Metadata must not expose the provider credential");
  assert.ok(!config.includes(providerKey), "Provider plaintext must stay out of YAML");
  const secrets = await readdir(join(data, "secrets"));
  assert.equal(secrets.length, 1);
  assert.equal((await stat(join(data, "secrets", secrets[0]))).mode & 0o777, 0o600);
  const storage = await page.evaluate(() => JSON.stringify({ local: { ...localStorage }, session: { ...sessionStorage } }));
  for (const secret of [masterKey, providerKey, applicationKey]) assert.ok(!storage.includes(secret), "Credentials must not enter browser storage");
  assert.deepEqual(externalRequests, []);
  assert.deepEqual(browserErrors, []);
  if (process.env.SETUP_INTEGRATION_SCREENSHOTS) {
    await mkdir(process.env.SETUP_INTEGRATION_SCREENSHOTS, { recursive: true });
    await page.screenshot({ path: resolve(process.env.SETUP_INTEGRATION_SCREENSHOTS, "setup-real-connected.png"), fullPage: true, mask: [page.locator("code").filter({ hasText: applicationKey })] });
  }
});
