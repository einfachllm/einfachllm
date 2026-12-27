import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";
import { LANGS, loadLang, saveLang } from "../src/lib/prefs.ts";
import { de } from "../src/locales/de.ts";
import { en } from "../src/locales/en.ts";
import { zh } from "../src/locales/zh.ts";

const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const bootStart = html.indexOf("<script>") + "<script>".length;
const boot = html.slice(bootStart, html.indexOf("</script>", bootStart));

// tsc proves the keys; only a run proves the values.
for (const [name, messages] of Object.entries({ de, zh })) {
  test(`${name} keeps every placeholder and leaves no message empty`, () => {
    assert.deepEqual(Object.keys(messages).sort(), Object.keys(en).sort());
    const placeholders = (text) => [...new Set(text.match(/\{\w+\}/g) ?? [])].sort();
    for (const [key, text] of Object.entries(messages)) {
      assert.ok(text.trim(), `${key} is empty`);
      assert.deepEqual(placeholders(text), placeholders(en[key]), key);
    }
  });
}

test("the start language follows the stored choice, then the browser", (t) => {
  const start = (stored, browser) => {
    const documentElement = { dataset: {}, lang: "" };
    const scope = {
      document: { documentElement },
      localStorage: { getItem: (key) => (key === "einfachllm.lang" ? stored : null), setItem() {} },
      navigator: { language: browser },
    };
    vm.runInNewContext(boot, scope);
    const before = documentElement.lang;
    for (const [name, value] of Object.entries(scope)) {
      Object.defineProperty(globalThis, name, { value, configurable: true });
    }
    const lang = loadLang();
    saveLang(lang);
    // The pre-paint script and the app agree on the `lang` attribute.
    assert.equal(documentElement.lang, before, `${stored} / ${browser}`);
    return lang;
  };
  const originals = ["document", "localStorage", "navigator"].map((name) => [
    name,
    Object.getOwnPropertyDescriptor(globalThis, name),
  ]);
  t.after(() => {
    for (const [name, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  });
  for (const lang of LANGS) assert.equal(start(lang, "fr-FR"), lang);
  assert.equal(start(null, "de-AT"), "de");
  for (const tag of ["zh", "zh-CN", "zh-SG", "zh-Hans-CN"]) assert.equal(start(null, tag), "zh", tag);
  // Traditional Chinese readers do not get Simplified strings by default.
  for (const tag of ["zh-TW", "zh-HK", "zh-Hant", "zh-Hant-TW", "fr-FR"]) assert.equal(start(null, tag), "en", tag);
  assert.equal(start("xx", "en-US"), "en");
});
