<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref } from "vue";
import { createGatewayScene, type VizApi, type Lang } from "./gateway-viz";

// The landing-page animation: one fixed view (the iso stack), no controls.
// It only runs while it is on screen and the tab is visible, and holds a
// still frame for visitors who ask for reduced motion.
const props = withDefaults(defineProps<{ lang?: Lang }>(), { lang: "de" });
const label =
  props.lang === "en"
    ? "Animation: requests flowing through the einfachllm gateway (simulation, no real data)"
    : "Animation: Anfragen fließen durch das einfachllm-Gateway (Simulation, keine echten Daten)";

const canvasEl = ref<HTMLCanvasElement | null>(null);
const rootEl = ref<HTMLElement | null>(null);
let api: VizApi | null = null;
let io: IntersectionObserver | null = null;
let inView = true;

function syncRunning() {
  if (!api) return;
  const pageVisible = typeof document === "undefined" || !document.hidden;
  if (inView && pageVisible) api.start();
  else api.stop();
}

onMounted(() => {
  if (!canvasEl.value) return;
  api = createGatewayScene(canvasEl.value, { lang: props.lang });

  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduce) api.pause(true);

  io = new IntersectionObserver(
    (entries) => {
      inView = entries[0]?.isIntersecting ?? true;
      syncRunning();
    },
    { threshold: 0.05 }
  );
  if (rootEl.value) io.observe(rootEl.value);
  document.addEventListener("visibilitychange", syncRunning);
  syncRunning();
});

onBeforeUnmount(() => {
  document.removeEventListener("visibilitychange", syncRunning);
  if (io) io.disconnect();
  api?.destroy();
  api = null;
});
</script>

<template>
  <figure class="gviz" ref="rootEl">
    <canvas ref="canvasEl" role="img" :aria-label="label"></canvas>
  </figure>
</template>
