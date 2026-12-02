<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref } from "vue";
import { createUmbrellaScene, type UmbrellaApi, type Lang } from "./umbrella-viz";

// The landing-page animation: the admin console's sign-in picture — the
// faceted umbrella over the gateway, requests passing access and guardrails —
// so visitors recognise the umbrella when they open the console. The canopy
// and handle are the SPA's LoginUmbrellaCanopy / LoginUmbrellaHandle
// (frontend/src/components/BrandMark.tsx). It only runs while it is on screen,
// the tab is visible and the screen is wide enough, and holds a still frame for
// reduced motion. On a narrow screen the CSS hides the canvas and shows only
// the umbrella and the card.
const props = withDefaults(defineProps<{ lang?: Lang }>(), { lang: "de" });
const en = props.lang === "en";
const label = en
  ? "Animation: requests flowing through the einfachllm gateway, past access limits and guardrails (simulation, no real data)"
  : "Animation: Anfragen fließen durch das einfachllm-Gateway, vorbei an Zugangs-Limits und Guardrails (Simulation, keine echten Daten)";
const t = en
  ? { title: "One endpoint", sim: "Simulation · no real data" }
  : { title: "Ein Endpunkt", sim: "Simulation · keine echten Daten" };

const rootEl = ref<HTMLElement | null>(null);
const canvasEl = ref<HTMLCanvasElement | null>(null);
const cardEl = ref<HTMLElement | null>(null);
let api: UmbrellaApi | null = null;
let io: IntersectionObserver | null = null;
let inView = true;
// Keep in step with the `.uviz canvas { display: none }` breakpoint in custom.css.
const NARROW = "(max-width: 720px)";
let narrow: MediaQueryList | null = null;

function syncRunning() {
  if (!api) return;
  if (inView && !document.hidden && !narrow?.matches) api.start();
  else api.stop();
}

onMounted(() => {
  if (!canvasEl.value || !cardEl.value || !rootEl.value) return;
  api = createUmbrellaScene(canvasEl.value, cardEl.value, rootEl.value, props.lang);
  io = new IntersectionObserver(
    (entries) => {
      inView = entries[0]?.isIntersecting ?? true;
      syncRunning();
    },
    { threshold: 0.05 }
  );
  io.observe(rootEl.value);
  narrow = window.matchMedia(NARROW);
  narrow.addEventListener("change", syncRunning);
  document.addEventListener("visibilitychange", syncRunning);
  syncRunning();
});

onBeforeUnmount(() => {
  document.removeEventListener("visibilitychange", syncRunning);
  narrow?.removeEventListener("change", syncRunning);
  narrow = null;
  io?.disconnect();
  api?.destroy();
  api = null;
});
</script>

<template>
  <figure class="uviz" ref="rootEl">
    <canvas ref="canvasEl" role="img" :aria-label="label"></canvas>
    <div class="uviz-center" aria-hidden="true">
      <svg class="uviz-canopy" viewBox="0 0 460 198" fill="none">
        <g>
          <path d="M84 44 L69 72 A15 15 0 0 0 84 87 Z" fill="var(--color-accent-400)" />
          <path d="M84 44 L99 72 A15 15 0 0 1 84 87 Z" fill="var(--color-accent-500)" />
          <path d="M162 12 L148 38 A14 14 0 0 0 162 52 Z" fill="var(--color-accent-400)" />
          <path d="M162 12 L176 38 A14 14 0 0 1 162 52 Z" fill="var(--color-accent-500)" />
          <path d="M298 12 L284 38 A14 14 0 0 0 298 52 Z" fill="var(--color-accent-400)" />
          <path d="M298 12 L312 38 A14 14 0 0 1 298 52 Z" fill="var(--color-accent-500)" />
          <path d="M376 44 L361 72 A15 15 0 0 0 376 87 Z" fill="var(--color-accent-400)" />
          <path d="M376 44 L391 72 A15 15 0 0 1 376 87 Z" fill="var(--color-accent-500)" />
        </g>
        <rect x="225" y="42" width="10" height="17" rx="5" fill="#c88a2b" />
        <g>
          <path d="M36 184 C52 116 120 70 214 65 C174 96 148 136 138 183 C106 170 68 170 36 184 Z" fill="var(--color-accent-700)" />
          <path d="M36 184 C52 116 120 70 214 65 L140 132 Z" fill="var(--color-accent-800)" opacity="0.45" />
          <path d="M140 132 L214 65 C174 96 148 136 138 183 Z" fill="var(--color-accent-600)" opacity="0.45" />
        </g>
        <g>
          <path d="M230 64 C188 94 162 134 152 183 C196 166 264 166 308 183 C298 134 272 94 230 64 Z" fill="var(--color-accent)" />
          <polygon points="230,64 184,120 230,132" fill="var(--color-accent-600)" opacity="0.65" />
          <polygon points="230,64 276,120 230,132" fill="var(--color-accent-500)" opacity="0.45" />
          <polygon points="230,132 152,183 230,170" fill="var(--color-accent-800)" opacity="0.45" />
          <polygon points="230,132 308,183 230,170" fill="var(--color-accent-700)" opacity="0.45" />
        </g>
        <g>
          <path d="M424 184 C408 116 340 70 246 65 C286 96 312 136 322 183 C354 170 392 170 424 184 Z" fill="var(--color-accent)" />
          <path d="M424 184 C408 116 340 70 246 65 L320 132 Z" fill="var(--color-accent-500)" opacity="0.35" />
          <path d="M320 132 L424 184 C392 170 354 170 322 183 Z" fill="var(--color-accent-700)" opacity="0.4" />
        </g>
        <rect x="226" y="173" width="8" height="25" rx="4" fill="#c88a2b" />
      </svg>
      <div class="uviz-card" ref="cardEl">
        <p class="uviz-brand">einfach<span>llm</span></p>
        <p class="uviz-title">{{ t.title }}</p>
        <ul class="uviz-routes">
          <li><b>POST</b> /v1/chat/completions</li>
          <li><b>POST</b> /v1/messages</li>
          <li><b>MCP</b> /mcp</li>
          <li><b>A2A</b> /a2a/{agent_id}</li>
        </ul>
        <p class="uviz-sim">{{ t.sim }}</p>
      </div>
      <svg class="uviz-handle" width="68" height="50" viewBox="0 0 68 50" fill="none">
        <path d="M34 0 V30 A12 12 0 0 1 10 30" stroke="#c88a2b" stroke-width="7" stroke-linecap="round" />
      </svg>
    </div>
  </figure>
</template>
