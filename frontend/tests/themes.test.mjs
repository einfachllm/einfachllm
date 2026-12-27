import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";
import { de } from "../src/locales/de.ts";
import { en } from "../src/locales/en.ts";
import { THEMES, loadTheme } from "../src/lib/prefs.ts";

const read = path => readFileSync(new URL(path, import.meta.url), "utf8");
const css = read("../src/index.css");
// The inline pre-paint script: the one <script> tag without attributes.
const html = read("../index.html");
const bootStart = html.indexOf("<script>") + "<script>".length;
const boot = html.slice(bootStart, html.indexOf("</script>", bootStart));

// Every `--color-*` a scheme's own block sets.
function tokens(theme) {
  const start = css.indexOf(`html[data-theme="${theme}"] {`);
  assert.notEqual(start, -1, `no block for ${theme}`);
  const body = css.slice(start, css.indexOf("\n}", start));
  return Object.fromEntries([...body.matchAll(/--color-([\w-]+): (#[0-9a-f]{6,8});/g)].map(m => [m[1], m[2]]));
}

const storage = value => ({ getItem: key => (key === "einfachllm.theme" ? value : null) });

function booted(value) {
  const documentElement = { dataset: {}, lang: "" };
  vm.runInNewContext(boot, { document: { documentElement }, localStorage: storage(value), navigator: { language: "en" } });
  return documentElement.dataset.theme ?? "broadsheet";
}

test("a stored theme, retired ones included, resolves alike before and after the app loads", t => {
  const before = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  t.after(() => (before ? Object.defineProperty(globalThis, "localStorage", before) : delete globalThis.localStorage));
  const expected = {
    broadsheet: "broadsheet", dark: "dark", porcelain: "porcelain", blossom: "blossom",
    sepia: "porcelain", terminal: "dark", colorful: "blossom", contrast: "blossom",
  };
  for (const [stored, theme] of [...Object.entries(expected), [null, "broadsheet"]]) {
    Object.defineProperty(globalThis, "localStorage", { value: storage(stored), configurable: true });
    assert.equal(loadTheme(), theme, `loadTheme(${stored})`);
    assert.equal(booted(stored), theme, `index.html with ${stored}`);
  }
});

test("every theme has a name in both languages and sets every token Dark sets", () => {
  const reference = Object.keys(tokens("dark"));
  assert.ok(reference.length > 40);
  for (const theme of THEMES) {
    assert.ok(en[`theme.${theme}`] && de[`theme.${theme}`], theme);
    if (theme === "broadsheet") continue; // the @theme defaults
    const own = tokens(theme);
    assert.deepEqual(reference.filter(name => !(name in own)), [], theme);
  }
});

function contrast(a, b) {
  const [hi, lo] = [a, b].map(hex => {
    const [r, g, bl] = [1, 3, 5]
      .map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
      .map(v => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  }).sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("the soft themes keep text readable (WCAG AA, 4.5:1)", () => {
  for (const theme of ["porcelain", "blossom"]) {
    const c = tokens(theme);
    for (const [ink, ground] of [
      ["slate-900", "slate-50"], ["slate-500", "slate-50"], ["slate-500", "white"],
      ["accent", "white"], ["accent", "slate-50"], ["on-accent", "accent"], ["slate-50", "accent"],
      ["accent-800", "accent-100"], ["accent2-800", "accent2-100"],
      ["red-600", "white"], ["red-700", "red-100"], ["green-700", "green-100"],
    ]) {
      const ratio = contrast(c[ink], c[ground]);
      assert.ok(ratio >= 4.5, `${theme}: ${ink} on ${ground} is ${ratio.toFixed(2)}:1`);
    }
  }
});
