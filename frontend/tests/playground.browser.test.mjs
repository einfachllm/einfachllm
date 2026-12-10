// Run after `npm run build`; install the browser once with `npx playwright install chromium`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createServer } from "node:http";
import { EventEmitter, once } from "node:events";
import { readFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve, extname } from "node:path";
import { chromium } from "playwright";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const modelNames = ["alpha", "beta", "gamma"];
const sse = (data) => `data: ${JSON.stringify(data)}\n\n`;

async function playground(t, { key = "browser-test-key" } = {}) {
  const requests = [];
  const arrivals = new EventEmitter();
  const server = createServer(async (req, res) => {
    const pathname = new URL(req.url, "http://localhost").pathname;
    const json = (data) => {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(data));
    };
    if (pathname === "/admin/session")
      return json({
        authenticated: true,
        kind: "user",
        user_id: "tester",
        permissions: { "playground:use": "all", "catalog:read": "all" },
      });
    if (pathname === "/admin/api/meta") return json({ version: "test", currency: "EUR" });
    if (pathname === "/admin/setup-status") return json({ first_run: false });
    if (pathname === "/admin/api/model-catalog")
      return json(modelNames.map((name) => ({ name, input_price: 1, output_price: 2 })));
    if (pathname === "/v1/models") return json({ data: modelNames.map((id) => ({ id })) });
    if (pathname === "/v1/chat/completions") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      res.writeHead(200, {
        "Content-Type": body.stream ? "text/event-stream" : "application/json",
        "Cache-Control": "no-cache",
        "x-request-id": `request-${requests.length}`,
      });
      res.flushHeaders();
      requests.push({ body, res, authorization: req.headers.authorization });
      arrivals.emit("request");
      return;
    }
    const relative = pathname.startsWith("/admin/app/assets/")
      ? pathname.slice("/admin/app/".length)
      : "index.html";
    const path = resolve(dist, relative);
    if (!path.startsWith(dist)) {
      res.writeHead(403).end();
      return;
    }
    try {
      const data = await readFile(path);
      res.setHeader(
        "Content-Type",
        {
          ".html": "text/html",
          ".js": "text/javascript",
          ".css": "text/css",
          ".woff2": "font/woff2",
        }[extname(path)] ?? "application/octet-stream",
      );
      res.end(data);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE,
  });
  t.after(() => browser.close());
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1100 },
    locale: "en-US",
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("dialog", (dialog) => dialog.accept());
  await page.addInitScript((storedKey) => {
    if (storedKey) sessionStorage.setItem("einfachllm.playground_key", storedKey);
    localStorage.setItem("sidebar-open", "closed");
  }, key);
  await page.goto(`http://127.0.0.1:${server.address().port}/admin/app/playground`);
  // Without a stored key no models load, so there is nothing to select yet.
  if (key) await page.getByRole("combobox", { name: "Model 1", exact: true }).selectOption("alpha");
  return {
    page,
    errors,
    requests,
    waitForRequests: async (count) => {
      while (requests.length < count) await once(arrivals, "request");
      return requests.slice(count - 3, count);
    },
    selectThree: async () => {
      await page.getByRole("button", { name: "Compare another model", exact: true }).click();
      await page.getByRole("button", { name: "Compare another model", exact: true }).click();
      assert.equal(
        await page.getByRole("combobox", { name: "Model 2", exact: true }).inputValue(),
        "beta",
      );
      assert.equal(
        await page.getByRole("combobox", { name: "Model 3", exact: true }).inputValue(),
        "gamma",
      );
    },
  };
}

function finish(request, content) {
  if (!request.body.stream) {
    request.res.end(JSON.stringify({
      model: request.body.model,
      choices: [{ message: { content }, finish_reason: "stop" }],
      usage: { prompt_tokens: 10, completion_tokens: 20 },
    }));
    return;
  }
  request.res.write(sse({ model: request.body.model, choices: [{ delta: { content } }] }));
  request.res.end(
    sse({
      choices: [{ delta: {}, finish_reason: "stop" }],
      usage: { prompt_tokens: 10, completion_tokens: 20 },
    }) + "data: [DONE]\n\n",
  );
}

async function screenshot(page, name) {
  if (!process.env.PLAYGROUND_SCREENSHOTS) return;
  await mkdir(process.env.PLAYGROUND_SCREENSHOTS, { recursive: true });
  await page.screenshot({
    path: resolve(process.env.PLAYGROUND_SCREENSHOTS, `${name}.png`),
    fullPage: true,
  });
}

test(
  "three models stream independently, preserve their history, and save/reload without credentials",
  { timeout: 40_000 },
  async (t) => {
    const f = await playground(t);
    const { page } = f;
    await f.selectThree();
    await page.getByRole("textbox", { name: "Message…", exact: true }).fill("Compare approaches");
    await page.getByRole("button", { name: "Send to 3 models", exact: true }).click();
    const first = await f.waitForRequests(3);
    // No response bytes have been released: reaching all three requests proves parallel dispatch.
    assert.deepEqual(first.map((r) => r.body.model).sort(), modelNames);
    for (const request of first) {
      assert.equal(request.authorization, "Bearer browser-test-key");
      assert.equal(request.body.stream_options.include_usage, true);
      assert.deepEqual(request.body.messages, [{ role: "user", content: "Compare approaches" }]);
      request.res.write(
        sse({ choices: [{ delta: { reasoning_content: `Thinking **${request.body.model}**` } }] }),
      );
    }
    const alpha = page.getByRole("region", { name: "alpha", exact: true });
    await alpha.getByText("Reasoning…", { exact: true }).waitFor();
    await alpha.locator("summary").click();
    await alpha.locator("details strong").getByText("alpha", { exact: true }).waitFor();
    const answers = Object.fromEntries(
      modelNames.map((name) => [
        name,
        `# ${name} answer\n\n| Item | Value |\n| --- | --- |\n| model | ${name} |\n\n\`\`\`js\nconst model = "${name}";\n\`\`\``,
      ]),
    );
    finish(
      first.find((r) => r.body.model === "alpha"),
      answers.alpha,
    );
    await alpha.getByRole("heading", { name: "alpha answer" }).waitFor();
    await page
      .getByRole("region", { name: "beta", exact: true })
      .getByRole("button", { name: "Stop", exact: true })
      .waitFor();
    assert.equal(await alpha.getByRole("table").count(), 1);
    for (const request of first.filter((r) => r.body.model !== "alpha"))
      finish(request, answers[request.body.model]);
    await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
    await screenshot(page, "playground-desktop");
    const composer = page.getByRole("textbox", { name: "Message…", exact: true });
    await composer.fill("Explain");
    await composer.press("Shift+Enter");
    await composer.pressSequentially("further");
    assert.equal(await composer.inputValue(), "Explain\nfurther");
    assert.equal(f.requests.length, 3);
    await composer.press("Enter");
    for (const request of await f.waitForRequests(6)) {
      assert.deepEqual(request.body.messages, [
        { role: "user", content: "Compare approaches" },
        { role: "assistant", content: answers[request.body.model] },
        { role: "user", content: "Explain\nfurther" },
      ]);
      finish(request, `${request.body.model} follow-up`);
    }
    await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
    await page
      .getByRole("textbox", { name: "Conversation title", exact: true })
      .fill("Saved comparison");
    await page.getByRole("button", { name: "Save conversation", exact: true }).click();
    const persisted = await page.evaluate(() => ({
      session: JSON.stringify(sessionStorage),
      local: JSON.stringify(localStorage),
    }));
    assert.ok(persisted.session.includes("Saved comparison"));
    assert.ok(!persisted.local.includes("Saved comparison"));
    assert.ok(!persisted.local.includes("browser-test-key"));
    await page.reload();
    await page
      .getByRole("button", { name: "Saved comparison alpha · beta · gamma", exact: true })
      .click();
    for (const model of modelNames)
      await page
        .getByRole("region", { name: model, exact: true })
        .getByText(`${model} follow-up`, { exact: true })
        .waitFor();
    assert.equal(await alpha.locator("details").count(), 1);
    await page.setViewportSize({ width: 390, height: 844 });
    const saveButton = page.getByRole("button", { name: "Save conversation", exact: true });
    await saveButton.scrollIntoViewIfNeeded();
    const saveBounds = await saveButton.boundingBox();
    assert.ok(saveBounds && saveBounds.x >= 0 && saveBounds.x + saveBounds.width <= 390);
    await screenshot(page, "playground-mobile");
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      true,
    );
    assert.deepEqual(f.errors, []);
  },
);

test(
  "one upstream failure and one stopped model leave the third usable; retry is isolated",
  { timeout: 30_000 },
  async (t) => {
    const f = await playground(t);
    const { page } = f;
    await f.selectThree();
    await page
      .getByRole("textbox", { name: "Message…", exact: true })
      .fill("Handle this independently");
    await page.getByRole("button", { name: "Send to 3 models", exact: true }).click();
    const first = await f.waitForRequests(3);
    first
      .find((r) => r.body.model === "alpha")
      .res.end(sse({ error: { message: "Upstream unavailable" } }));
    const betaRequest = first.find((r) => r.body.model === "beta");
    betaRequest.res.write(sse({ choices: [{ delta: { content: "Partial beta" } }] }));
    const beta = page.getByRole("region", { name: "beta", exact: true });
    await beta.getByText("Partial beta", { exact: true }).waitFor();
    const disconnected = once(betaRequest.res, "close");
    await beta.getByRole("button", { name: "Stop", exact: true }).click();
    await disconnected;
    await beta.getByText("Stopped — partial response kept.", { exact: true }).waitFor();
    await page
      .getByRole("region", { name: "alpha", exact: true })
      .getByRole("alert")
      .getByText("Upstream unavailable")
      .waitFor();
    finish(
      first.find((r) => r.body.model === "gamma"),
      "Gamma completed",
    );
    await page
      .getByRole("region", { name: "gamma", exact: true })
      .getByText("Gamma completed", { exact: true })
      .waitFor();
    await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
    await page
      .getByRole("region", { name: "alpha", exact: true })
      .getByRole("button", { name: "Regenerate", exact: true })
      .click();
    await f.waitForRequests(4);
    assert.equal(f.requests.length, 4);
    assert.equal(f.requests[3].body.model, "alpha");
    assert.deepEqual(f.requests[3].body.messages, [
      { role: "user", content: "Handle this independently" },
    ]);
    finish(f.requests[3], "Alpha recovered");
    await page
      .getByRole("region", { name: "alpha", exact: true })
      .getByText("Alpha recovered", { exact: true })
      .waitFor();
    assert.equal(await beta.getByText("Partial beta", { exact: true }).count(), 1);
    assert.deepEqual(f.errors, []);
  },
);

test("each model sends and restores its own system prompt and generation settings", { timeout: 40_000 }, async (t) => {
  const f = await playground(t);
  const { page } = f;
  await page.getByRole("button", { name: "Compare another model", exact: true }).click();
  const configurations = [
    { model: "alpha", system: "Explain concisely", temperature: "0", maxTokens: "128", topP: "0.7", stream: false, effort: "high" },
    { model: "beta", system: "Explore alternatives", temperature: "0.8", maxTokens: "512", topP: "0.9", stream: true, effort: "" },
  ];
  for (const settings of configurations) {
    const details = page.locator("details").filter({ has: page.locator("summary").getByText(`Settings for ${settings.model}`, { exact: true }) });
    await details.locator("summary").click();
    await details.getByRole("textbox", { name: "system prompt (optional)", exact: true }).fill(settings.system);
    await details.getByRole("spinbutton", { name: "temperature", exact: true }).fill(settings.temperature);
    await details.getByRole("spinbutton", { name: "maxTokens", exact: true }).fill(settings.maxTokens);
    await details.getByRole("spinbutton", { name: "topP", exact: true }).fill(settings.topP);
    await details.getByRole("checkbox", { name: "Stream response", exact: true }).setChecked(settings.stream);
    await details.getByRole("combobox", { name: "reasoning_effort", exact: true }).selectOption(settings.effort);
  }
  await page.getByRole("textbox", { name: "Message…", exact: true }).fill("One question, different settings");
  await page.getByRole("button", { name: "Send to 2 models", exact: true }).click();
  await f.waitForRequests(2);
  for (const settings of configurations) {
    const request = f.requests.find(request => request.body.model === settings.model);
    assert.equal(request.body.temperature, Number(settings.temperature));
    assert.equal(request.body.max_tokens, Number(settings.maxTokens));
    assert.equal(request.body.top_p, Number(settings.topP));
    assert.equal(request.body.stream, settings.stream);
    // An untouched effort is not sent at all.
    assert.equal(request.body.reasoning_effort, settings.effort || undefined);
    assert.deepEqual(request.body.messages, [
      { role: "system", content: settings.system },
      { role: "user", content: "One question, different settings" },
    ]);
    if (!settings.stream) assert.equal(request.body.stream_options, undefined);
    finish(request, `${settings.model} configured reply`);
  }
  await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
  await page.getByRole("textbox", { name: "Conversation title", exact: true }).fill("Independent settings");
  await page.getByRole("button", { name: "Save conversation", exact: true }).click();
  await page.reload();
  await page.getByRole("button", { name: "Independent settings alpha · beta", exact: true }).click();
  for (const settings of configurations) {
    const details = page.locator("details").filter({ has: page.locator("summary").getByText(`Settings for ${settings.model}`, { exact: true }) });
    await details.locator("summary").click();
    assert.equal(await details.getByRole("textbox", { name: "system prompt (optional)", exact: true }).inputValue(), settings.system);
    assert.equal(await details.getByRole("spinbutton", { name: "temperature", exact: true }).inputValue(), settings.temperature);
    assert.equal(await details.getByRole("spinbutton", { name: "maxTokens", exact: true }).inputValue(), settings.maxTokens);
    assert.equal(await details.getByRole("spinbutton", { name: "topP", exact: true }).inputValue(), settings.topP);
    assert.equal(await details.getByRole("checkbox", { name: "Stream response", exact: true }).isChecked(), settings.stream);
    assert.equal(await details.getByRole("combobox", { name: "reasoning_effort", exact: true }).inputValue(), settings.effort);
    await page.getByRole("region", { name: settings.model, exact: true }).getByText(`${settings.model} configured reply`, { exact: true }).waitFor();
  }
  assert.deepEqual(f.errors, []);
});

test("a model can join an active conversation and answer independently with inherited history", { timeout: 40_000 }, async (t) => {
  const f = await playground(t);
  const { page } = f;
  const composer = page.getByRole("textbox", { name: "Message…", exact: true });
  await composer.fill("First question");
  await composer.press("Enter");
  await f.waitForRequests(1);
  finish(f.requests[0], "Original alpha answer");
  await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
  await composer.fill("Second question");
  await composer.press("Enter");
  await f.waitForRequests(2);
  // Keep alpha's response open while adding and choosing an idle comparison model.
  await page.getByRole("button", { name: "Compare another model", exact: true }).click();
  await page.getByRole("combobox", { name: "Model 2", exact: true }).selectOption("gamma");
  assert.equal(f.requests.length, 2);
  const gamma = page.getByRole("region", { name: "gamma", exact: true });
  await gamma.getByText("Original alpha answer", { exact: true }).waitFor();
  await gamma.getByText("Context from alpha", { exact: true }).waitFor();
  await gamma.getByRole("button", { name: "Regenerate", exact: true }).click();
  await f.waitForRequests(3);
  assert.equal(f.requests[2].body.model, "gamma");
  assert.deepEqual(f.requests[2].body.messages, [
    { role: "user", content: "First question" },
    { role: "assistant", content: "Original alpha answer" },
    { role: "user", content: "Second question" },
  ]);
  finish(f.requests[2], "Gamma comparison answer");
  await gamma.getByText("Gamma comparison answer", { exact: true }).waitFor();
  await page.getByRole("region", { name: "alpha", exact: true }).getByRole("button", { name: "Stop", exact: true }).waitFor();
  finish(f.requests[1], "Alpha second answer");
  await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
  await composer.fill("Third question");
  await composer.press("Enter");
  await f.waitForRequests(5);
  for (const request of f.requests.slice(3)) {
    assert.deepEqual(request.body.messages, [
      { role: "user", content: "First question" },
      { role: "assistant", content: "Original alpha answer" },
      { role: "user", content: "Second question" },
      { role: "assistant", content: request.body.model === "alpha" ? "Alpha second answer" : "Gamma comparison answer" },
      { role: "user", content: "Third question" },
    ]);
    finish(request, `${request.body.model} third answer`);
  }
  await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
  assert.deepEqual(f.errors, []);
});

test("wheel scrolling continues to the page at a response boundary and over a focused model selector", { timeout: 30_000 }, async (t) => {
  const f = await playground(t);
  const { page } = f;
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByRole("textbox", { name: "Message…", exact: true }).fill("Give a detailed explanation");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await f.waitForRequests(1);
  finish(f.requests[0], Array.from({ length: 24 }, (_, index) => `## Section ${index + 1}\n\nA detailed paragraph explains this part of the answer with enough text to wrap across the response panel.`).join("\n\n"));
  await page.getByRole("button", { name: "Stop all", exact: true }).waitFor({ state: "hidden" });
  const region = page.getByRole("region", { name: "alpha", exact: true });
  const scroller = region.locator("div.overflow-y-auto");
  await region.getByRole("heading", { name: "Section 24", exact: true }).waitFor({ state: "attached" });
  await page.evaluate(() => document.fonts.ready);
  await scroller.scrollIntoViewIfNeeded();
  await scroller.evaluate(element => {
    window.scrollTo(0, window.scrollY + element.getBoundingClientRect().top - 150);
    element.scrollTop = element.scrollHeight;
  });
  const box = await scroller.boundingBox();
  assert.ok(box);
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  const beforeResponseWheel = await page.evaluate(() => window.scrollY);
  // Two wheel ticks form a gesture: a fractional final pixel in the panel
  // can consume the first tick, but the next must continue onto the page.
  await page.mouse.wheel(0, 400);
  await page.mouse.wheel(0, 400);
  await page.waitForFunction(before => window.scrollY > before, beforeResponseWheel);
  const select = page.getByRole("combobox", { name: "Model 1", exact: true });
  await select.scrollIntoViewIfNeeded();
  await select.focus();
  await select.hover();
  const beforeSelectWheel = await page.evaluate(() => window.scrollY);
  await page.mouse.wheel(0, 400);
  await page.waitForFunction(before => window.scrollY > before, beforeSelectWheel);
  assert.equal(await select.inputValue(), "alpha");
  assert.deepEqual(f.errors, []);
});

test("removing the middle running model cancels only its request and leaves other models intact", { timeout: 30_000 }, async (t) => {
  const f = await playground(t);
  const { page } = f;
  await f.selectThree();
  await page.getByRole("textbox", { name: "Message…", exact: true }).fill("Keep each response independent");
  await page.getByRole("button", { name: "Send to 3 models", exact: true }).click();
  const first = await f.waitForRequests(3);
  const betaRequest = first.find(request => request.body.model === "beta");
  const disconnected = once(betaRequest.res, "close");
  await page.getByRole("button", { name: "Remove beta", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Remove", exact: true }).click();
  await disconnected;
  assert.equal(await page.getByRole("region", { name: "beta", exact: true }).count(), 0);
  assert.equal(await page.getByRole("combobox", { name: "Model 2", exact: true }).inputValue(), "gamma");
  for (const request of first.filter(request => request.body.model !== "beta")) {
    assert.equal(request.res.destroyed, false);
    finish(request, `${request.body.model} survives removal`);
    await page.getByRole("region", { name: request.body.model, exact: true }).getByText(`${request.body.model} survives removal`, { exact: true }).waitFor();
  }
  await page.getByRole("button", { name: "Remove alpha", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Remove", exact: true }).click();
  assert.equal(await page.getByRole("region", { name: "alpha", exact: true }).count(), 0);
  await page.getByRole("region", { name: "gamma", exact: true }).getByText("gamma survives removal", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Remove gamma", exact: true }).isDisabled(), true);
  await page.getByRole("button", { name: "Compare another model", exact: true }).click();
  assert.equal(await page.getByRole("combobox", { name: "Model 1", exact: true }).inputValue(), "gamma");
  assert.equal(await page.getByRole("combobox", { name: "Model 2", exact: true }).inputValue(), "alpha");
  assert.equal(f.requests.length, 3);
  assert.deepEqual(f.errors, []);
});

test("setup asks for a key first and keeps the field in place while it is typed", { timeout: 30_000 }, async (t) => {
  const f = await playground(t, { key: "" });
  const { page } = f;
  const connect = page.getByRole("region", { name: "Connect API key", exact: true });
  const models = page.getByRole("region", { name: "Select up to 3 models", exact: true });
  await models.getByText("No models loaded yet", { exact: true }).waitFor();
  // No model picker before a key has loaded the models it may use.
  assert.equal(await page.getByRole("combobox", { name: "Model 1", exact: true }).count(), 0);
  await connect.getByLabel("API key (ein_…)", { exact: true }).fill("ein_typed_key");
  // Typing a key must not move or collapse the field under the cursor.
  assert.equal(await connect.getByLabel("API key (ein_…)", { exact: true }).inputValue(), "ein_typed_key");
  await screenshot(page, "playground-setup");
  assert.deepEqual(f.errors, []);
});

test("once models are loaded the connection folds into one summary line", { timeout: 30_000 }, async (t) => {
  const f = await playground(t);
  const { page } = f;
  const strip = page.locator("details").filter({ has: page.locator("summary").getByText("API connected", { exact: true }) });
  await strip.waitFor();
  assert.equal(await strip.evaluate((element) => element.open), false);
  assert.equal(await page.getByRole("region", { name: "Connect API key", exact: true }).count(), 0);
  // The key is never shown in full in the summary.
  assert.equal(await strip.locator("summary").getByText("browser-test-key").count(), 0);
  await strip.locator("summary").getByText("MCP tools: off", { exact: true }).waitFor();
  await strip.locator("summary").click();
  await strip.getByLabel("API key (ein_…)", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Compare another model", exact: true }).click();
  await screenshot(page, "playground-compare");
  assert.deepEqual(f.errors, []);
});
