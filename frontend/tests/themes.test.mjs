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

// Every scheme's full palette: the @theme defaults (Broadsheet) under its own block.
function palette(theme) {
  const start = css.indexOf("@theme {");
  const defaults = css.slice(start, css.indexOf("\n}", start));
  const base = Object.fromEntries([...defaults.matchAll(/--color-([\w-]+): (#[0-9a-f]{6,8}|var\(--color-[\w-]+\));/g)].map(m => [m[1], m[2]]));
  const all = { ...base, ...(theme === "broadsheet" ? {} : tokens(theme)) };
  const resolve = value => (value.startsWith("var(") ? resolve(all[value.slice(12, -1)]) : value);
  return Object.fromEntries(Object.entries(all).map(([name, value]) => [name, resolve(value)]));
}

const channels = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));

// `ink` may be see-through (#rrggbbaa); it is laid over `ground` first.
function contrast(ink, ground) {
  const alpha = ink.length === 9 ? parseInt(ink.slice(7), 16) / 255 : 1;
  const under = channels(ground);
  const shown = channels(ink).map((v, i) => v * alpha + under[i] * (1 - alpha));
  const [hi, lo] = [shown, under].map(rgb => {
    const [r, g, b] = rgb.map(v => v / 255).map(v => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }).sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("every theme keeps text readable (WCAG AA, 4.5:1)", () => {
  const low = [];
  for (const theme of THEMES) {
    const c = palette(theme);
    for (const [ink, ground] of [
      // Text and links on the page, on cards and in the rail.
      ...["slate-900", "slate-500", "slate-400", "accent"].flatMap(name => ["slate-50", "white", "rail"].map(on => [name, on])),
      ["ink-60", "slate-50"], ["ink-60", "white"], ["danger", "slate-50"], ["danger", "white"],
      ["green-600", "white"], ["amber-700", "white"], ["amber-700", "slate-50"],
      // Text on a fill.
      ["on-accent", "accent"], ["slate-50", "accent"], ["on-accent", "accent-600"], ["on-accent", "danger"],
      ["on-selected", "selected"], ["slate-900", "track"],
      ["accent-800", "accent-100"], ["accent2-800", "accent2-100"], ["slate-700", "slate-100"],
      ["red-700", "red-100"], ["green-700", "green-100"], ["amber-700", "amber-100"],
    ]) {
      const ratio = contrast(c[ink], c[ground]);
      if (ratio < 4.5) low.push(`${theme}: ${ink} on ${ground} is ${ratio.toFixed(2)}:1`);
    }
  }
  assert.deepEqual(low, []);
});

test("Broadsheet and Dark order their surfaces from dark to light: rail, page, card", () => {
  for (const theme of ["broadsheet", "dark"]) {
    const c = palette(theme);
    const fromBlack = name => contrast(c[name], "#000000");
    assert.ok(fromBlack("rail") < fromBlack("slate-50") && fromBlack("slate-50") < fromBlack("white"), theme);
  }
});

test("healthy never wears the accent, which marks what can be pressed", () => {
  for (const theme of THEMES) {
    const c = palette(theme);
    const [red, green, blue] = channels(c["green-600"]);
    assert.ok(green > red && green > blue, `${theme}: green-600 is ${c["green-600"]}`);
  }
});
