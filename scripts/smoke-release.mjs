// Verify an archive exactly as a user unpacks it, outside any source checkout.
// Usage: node scripts/smoke-release.mjs /absolute/path/einfachllm-*.tar.gz (or .zip on Windows)
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, mkdir, readdir, readFile, rm, stat } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const archive = process.argv[2];
assert.ok(archive, "Pass the release archive to verify");
const scratch = await mkdtemp(join(tmpdir(), "einfachllm-release-"));
let child;
async function stop() {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, "exit");
  child.kill("SIGTERM");
  const timeout = setTimeout(() => child.kill("SIGKILL"), 10_000);
  await exited;
  clearTimeout(timeout);
}

try {
  const extracted = join(scratch, "extracted");
  const unrelated = join(scratch, "unrelated-working-directory");
  await mkdir(extracted);
  await mkdir(unrelated);
  // Windows' own bsdtar reads the .zip; a GNU tar earlier on PATH cannot.
  const windows = process.platform === "win32";
  const tar = windows ? join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe") : "tar";
  execFileSync(tar, ["-xf", resolve(archive), "-C", extracted]);
  const entries = await readdir(extracted);
  assert.equal(entries.length, 1, "Archive must have one top-level directory");
  const binary = join(extracted, entries[0], windows ? "einfachllm.exe" : "einfachllm");
  const data = join(scratch, "data");
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (name.startsWith("EINFACHLLM_") || ["DATABASE_URL", "OPENAI_API_KEY"].includes(name)) delete env[name];
  }
  let masterKey;
  for (let run = 0; run < 2; run++) {
    const listener = createServer();
    listener.listen(0, "127.0.0.1");
    await once(listener, "listening");
    const port = listener.address().port;
    await new Promise(resolve => listener.close(resolve));
    child = spawn(binary, ["serve", "--no-browser", "--data-dir", data, "--port", String(port)], {
      cwd: unrelated, env, stdio: "ignore",
    });
    let launchError;
    child.on("error", error => { launchError = error; });
    const base = `http://127.0.0.1:${port}`;
    let ready = false;
    for (let attempt = 0; attempt < 300; attempt++) {
      if (launchError) throw launchError;
      assert.equal(child.exitCode, null, "Packaged gateway exited during startup");
      const health = await fetch(`${base}/health`, { signal: AbortSignal.timeout(1000) }).catch(() => null);
      if (health?.ok) { ready = true; break; }
      await delay(100);
    }
    assert.ok(ready, "Packaged gateway did not become healthy");
    for (const path of ["/admin/app", "/admin/app/setup"]) {
      const response = await fetch(`${base}${path}`, { signal: AbortSignal.timeout(5000) });
      assert.equal(response.status, 200, `${path} must serve the packaged SPA`);
      assert.match(response.headers.get("content-type"), /text\/html/);
      const html = await response.text();
      const assets = [...html.matchAll(/(?:src|href)="(\/admin\/app\/assets\/[^"?#]+)"/g)].map(match => match[1]);
      assert.ok(assets.some(asset => asset.endsWith(".js")), "SPA must reference a built JavaScript asset");
      for (const asset of assets) {
        const resource = await fetch(`${base}${asset}`, { signal: AbortSignal.timeout(5000) });
        assert.equal(resource.status, 200, `${asset} must be included in the archive`);
        assert.ok((await resource.arrayBuffer()).byteLength > 0);
      }
    }
    const storedKey = await readFile(join(data, "master-key"), "utf8");
    assert.ok(storedKey.trim().length >= 32, "First start must persist a generated master key");
    if (run === 0) masterKey = storedKey;
    else assert.equal(storedKey, masterKey, "Restart must preserve credentials");
    assert.ok((await stat(join(data, "einfachllm.db"))).size > 0);
    await stop();
  }
  console.log("Release smoke passed: extracted SPA/assets, healthy startup and persistent restart from an unrelated cwd.");
} finally {
  await stop();
  await rm(scratch, { recursive: true, force: true });
}
