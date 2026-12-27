<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from "vue";
import { withBase } from "vitepress";
import releases from "./history.json";

// The landing page's release history: the umbrella's canopy is split into one
// panel per theme, and each release adds a band to the panels it touched, so
// the canopy widens as the gateway grew. The selected release's features fall
// as drops. The SVG is computed in the template, so the static render already
// shows the latest release; the slider and play button only need JavaScript.
// history.json is checked against CHANGELOG.md by scripts/sync-reference.mjs.

type Theme = "apis" | "agents" | "gov" | "sec" | "ops";
type Release = { version: string; date: string; title: string; features: Partial<Record<Theme, string[]>> };

const R = releases as Release[];
const THEMES: { key: Theme; name: string; short: string }[] = [
  { key: "apis", name: "APIs and routing", short: "APIs" },
  { key: "agents", name: "Agents, MCP and A2A", short: "Agents" },
  { key: "gov", name: "Governance and cost", short: "Governance" },
  { key: "sec", name: "Security and identity", short: "Security" },
  { key: "ops", name: "Platform and operations", short: "Platform" },
];
const LAST = R.length - 1;

// Fixed drawing space; the SVG scales with its box.
const W = 720, H = 430, CX = W / 2, CY = 300, RMAX = 230, RMIN = 18;

const sel = ref(LAST);
const playing = ref(false);
let timer: ReturnType<typeof setInterval> | null = null;

const count = (r: Release, k: Theme) => r.features[k]?.length ?? 0;
const totals = THEMES.map((t) => R.reduce((a, r) => a + count(r, t.key), 0));
const MAX = Math.max(...totals);
// Area grows with the feature count: the radius goes with its square root.
const radius = (n: number) => RMIN + (RMAX - RMIN) * Math.sqrt(n / MAX);
const pt = (r: number, a: number) => `${(CX + r * Math.cos(a)).toFixed(1)} ${(CY + r * Math.sin(a)).toFixed(1)}`;
const SEG = Math.PI / THEMES.length;

const bands = computed(() =>
  THEMES.flatMap((t, j) => {
    const a0 = Math.PI + j * SEG, a1 = a0 + SEG;
    let acc = 0;
    return R.slice(0, sel.value + 1).flatMap((r, i) => {
      const n = count(r, t.key);
      if (!n) return [];
      const ri = radius(acc), ro = radius(acc + n);
      acc += n;
      return [{
        key: `${t.key}-${r.version}`,
        theme: t.key,
        current: i === sel.value,
        age: (i + 1) / (sel.value + 1),
        title: `${r.version} · ${t.name}: ${r.features[t.key]!.join(", ")}`,
        d: `M${pt(ri, a0)} A${ri} ${ri} 0 0 1 ${pt(ri, a1)} L${pt(ro, a1)} A${ro} ${ro} 0 0 0 ${pt(ro, a0)}Z`,
      }];
    });
  })
);

const labels = computed(() =>
  THEMES.map((t, j) => {
    const n = R.slice(0, sel.value + 1).reduce((a, r) => a + count(r, t.key), 0);
    const a = Math.PI + (j + 0.5) * SEG, rr = radius(n) + 16, c = Math.cos(a);
    return {
      key: t.key, text: `${t.short} ${n}`,
      x: CX + rr * c, y: CY + rr * Math.sin(a),
      anchor: c < -0.3 ? "end" : c > 0.3 ? "start" : "middle",
    };
  })
);

const drops = computed(() =>
  THEMES.flatMap((t, j) => {
    const fs = R[sel.value].features[t.key] ?? [];
    return fs.map((name, m) => {
      const a = Math.PI + SEG * (j + (m + 1) / (fs.length + 1));
      // The outermost panels' labels stand beside the canopy: keep clear of them.
      const outer = j === 0 || j === THEMES.length - 1;
      const r0 = RMAX + 22 + (m % 2) * 18 + (outer ? 64 : 0);
      const x = CX + r0 * Math.cos(a), y = Math.max(CY + r0 * Math.sin(a) - 24, 16);
      return {
        key: `${R[sel.value].version}-${t.key}-${m}`, theme: t.key, title: name,
        delay: `${(m * 0.12 + j * 0.07).toFixed(2)}s`,
        d: `M${x} ${y - 9} C${x + 6} ${y - 1} ${x + 6} ${y + 5} ${x} ${y + 5} C${x - 6} ${y + 5} ${x - 6} ${y - 1} ${x} ${y - 9}Z`,
      };
    });
  })
);

const release = computed(() => R[sel.value]);
const groups = computed(() => THEMES.filter((t) => release.value.features[t.key]?.length));
const soFar = computed(() =>
  R.slice(0, sel.value + 1).reduce((a, r) => a + THEMES.reduce((b, t) => b + count(r, t.key), 0), 0)
);
const day = (d: string) => new Date(`${d}T12:00:00Z`);
const since = computed(() => Math.round((day(release.value.date).getTime() - day(R[0].date).getTime()) / 864e5));
const dateText = computed(() =>
  day(release.value.date).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })
);
// VitePress slugs "## [0.4.2] - 2026-12-13" as "_0-4-2-2026-12-13".
const notes = computed(() =>
  withBase(`/reference/changelog#_${release.value.version.replace(/\./g, "-")}-${release.value.date}`)
);

function stop() {
  if (timer) clearInterval(timer);
  timer = null;
  playing.value = false;
}
function pick(i: number) {
  stop();
  sel.value = i;
}
function play() {
  if (playing.value) return stop();
  sel.value = 0;
  playing.value = true;
  timer = setInterval(() => {
    sel.value++;
    if (sel.value >= LAST) stop();
  }, 1300);
}
onBeforeUnmount(stop);
</script>

<template>
  <div class="ru">
    <figure class="ru-stage">
      <svg :viewBox="`0 0 ${W} ${H}`" role="img"
        :aria-label="`The einfachllm umbrella at version ${release.version}: one canopy panel per theme, widened by the ${soFar} highlights released so far.`">
        <path :d="`M${CX} ${CY} V${CY + 100} a14 14 0 0 1 -28 0`" class="ru-handle" />
        <path v-for="b in bands" :key="b.key" :d="b.d" :class="['ru-band', `ru-${b.theme}`, { 'ru-cur': b.current }]"
          :style="{ '--age': b.age }"><title>{{ b.title }}</title></path>
        <line :x1="CX - RMAX" :y1="CY" :x2="CX + RMAX" :y2="CY" class="ru-rim" />
        <circle :cx="CX" :cy="CY - 4" r="5" class="ru-tip" />
        <text v-for="l in labels" :key="l.key" :x="l.x" :y="l.y" :text-anchor="l.anchor"
          :class="['ru-label', `ru-${l.key}`]">{{ l.text }}</text>
        <path v-for="d in drops" :key="d.key" :d="d.d" :class="['ru-drop', `ru-${d.theme}`]"
          :style="{ animationDelay: d.delay }"><title>{{ d.title }}</title></path>
      </svg>
      <div class="ru-controls">
        <button type="button" class="ru-play" :aria-pressed="playing" @click="play">{{ playing ? "Pause" : "Play" }}</button>
        <div class="ru-track">
          <input type="range" min="0" :max="LAST" step="1" :value="sel" aria-label="Release"
            :aria-valuetext="`Version ${release.version}`" @input="pick(+($event.target as HTMLInputElement).value)" />
          <div class="ru-ticks" :style="{ gridTemplateColumns: `repeat(${R.length}, minmax(0, 1fr))` }">
            <button v-for="(r, i) in R" :key="r.version" type="button" :class="{ on: i === sel }"
              :aria-current="i === sel ? 'true' : undefined" @click="pick(i)">{{ r.version }}</button>
          </div>
        </div>
      </div>
    </figure>
    <div class="ru-panel" aria-live="polite">
      <h3>v{{ release.version }}</h3>
      <p class="ru-date">{{ dateText }}</p>
      <p class="ru-title">{{ release.title }}</p>
      <template v-for="t in groups" :key="t.key">
        <h4><i :class="`ru-${t.key}`" />{{ t.name }}</h4>
        <ul><li v-for="f in release.features[t.key]" :key="f">{{ f }}</li></ul>
      </template>
      <div class="ru-sum">
        <div><b>{{ sel + 1 }}</b><span>releases</span></div>
        <div><b>{{ soFar }}</b><span>highlights</span></div>
        <div><b>{{ since }}</b><span>days since 0.1.0</span></div>
      </div>
      <a class="ru-notes" :href="notes">Release notes for {{ release.version }}</a>
    </div>
  </div>
</template>

<style scoped>
.ru {
  --ru-apis: #0e7c9c; --ru-agents: #d1177e; --ru-gov: #c47f22; --ru-sec: #00506b; --ru-ops: #5c6a70;
  /* The oldest band's opacity; newer bands run up to 1. */
  --ru-fade: 0.35;
  display: grid; grid-template-columns: minmax(0, 1fr) 300px; gap: 1.5rem; align-items: start; margin-top: 2rem;
}
@media (max-width: 860px) { .ru { grid-template-columns: minmax(0, 1fr); } }
.ru-stage { margin: 0; background: var(--vp-c-bg-soft); border-radius: 16px; padding: 12px 16px 16px; }
svg { display: block; width: 100%; height: auto; }
.ru-apis { fill: var(--ru-apis); background: var(--ru-apis); }
.ru-agents { fill: var(--ru-agents); background: var(--ru-agents); }
.ru-gov { fill: var(--ru-gov); background: var(--ru-gov); }
.ru-sec { fill: var(--ru-sec); background: var(--ru-sec); }
.ru-ops { fill: var(--ru-ops); background: var(--ru-ops); }
.ru-band { stroke: var(--vp-c-bg-soft); stroke-width: 1; opacity: calc(var(--ru-fade) + (1 - var(--ru-fade)) * var(--age)); transition: opacity 0.4s; }
.ru-band.ru-cur { stroke-width: 2.5; }
.ru-handle { fill: none; stroke: var(--ru-gov); stroke-width: 7; stroke-linecap: round; }
.ru-rim { stroke: var(--vp-c-text-1); stroke-width: 2; opacity: 0.25; }
.ru-tip { fill: var(--ru-gov); }
.ru-label { font-size: 13px; font-weight: 600; }
/* The SVG scales down with its box; keep the canopy labels legible on a phone. */
@media (max-width: 560px) { .ru-label { font-size: 24px; } }
.ru-drop { animation: ru-fall 1.1s ease-out both; }
@keyframes ru-fall { 0% { transform: translateY(-30px); opacity: 0; } 25% { opacity: 1; } 100% { transform: none; opacity: 1; } }
@media (prefers-reduced-motion: reduce) { .ru-drop { animation: none; } .ru-band { transition: none; } }
.ru-controls { display: flex; align-items: center; gap: 14px; margin-top: 8px; }
/* On a phone the version numbers need the whole width. */
@media (max-width: 560px) {
  .ru-controls { flex-direction: column; align-items: stretch; }
  .ru-ticks { font-size: 11px; }
}
.ru-play {
  min-height: 44px; min-width: 76px; padding: 0 18px; border-radius: 999px; font-weight: 600;
  background: var(--vp-c-text-1); color: var(--vp-c-bg);
}
.ru-track { flex: 1; min-width: 0; }
.ru-track input { width: 100%; height: 28px; margin: 0; accent-color: var(--landing-accent, #0e7c9c); }
.ru-ticks { display: grid; font-size: 13px; color: var(--vp-c-text-2); }
.ru-ticks button { min-height: 32px; border-radius: 6px; }
.ru-ticks button:first-child { text-align: left; }
.ru-ticks button:last-child { text-align: right; }
.ru-ticks button.on { color: var(--landing-accent, #0e7c9c); font-weight: 700; }
.ru button:focus-visible, .ru input:focus-visible, .ru a:focus-visible { outline: 3px solid var(--landing-accent, #0e7c9c); outline-offset: 2px; }
.ru-panel { background: var(--vp-c-bg-soft); border-radius: 16px; padding: 20px 22px; }
.ru-panel h3 { margin: 0; font-size: 1.6rem; line-height: 1.1; }
.ru-date { margin: 4px 0 8px; font-size: 0.85rem; color: var(--vp-c-text-2); }
.ru-title { margin: 0 0 10px; font-weight: 600; }
.ru-panel h4 { display: flex; align-items: center; gap: 8px; margin: 12px 0 2px; font-size: 0.8rem; font-weight: 600; color: var(--vp-c-text-2); }
.ru-panel h4 i { width: 10px; height: 10px; border-radius: 50%; flex: none; }
.ru-panel ul { margin: 0; padding-left: 18px; font-size: 0.93rem; }
.ru-sum { display: flex; gap: 20px; margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--vp-c-divider); }
.ru-sum b { display: block; font-size: 1.5rem; line-height: 1.1; }
.ru-sum span { font-size: 0.8rem; color: var(--vp-c-text-2); }
.ru-notes { display: inline-block; margin-top: 14px; font-size: 0.9rem; font-weight: 600; color: var(--ru-apis); }
</style>

<style>
/* Not scoped: VitePress marks dark mode with .dark on <html>, outside the component. */
.dark .ru { --ru-apis: #3fb3d6; --ru-agents: #f05aa8; --ru-gov: #e3a54d; --ru-sec: #7fc6e0; --ru-ops: #a9b6bb; --ru-fade: 0.6; }
</style>
