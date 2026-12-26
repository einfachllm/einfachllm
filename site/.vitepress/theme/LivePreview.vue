<script setup lang="ts">
// The released admin console, clickable, in a browser frame. It is a page of
// its own under live/ (site/scripts/live-preview); it loads on click, so the
// landing page stays light and an iframe never catches the scroll unasked.
import { computed, nextTick, ref } from "vue";
import { useData, withBase } from "vitepress";

const { theme } = useData();
const version = computed(() => theme.value.livePreview as string);
const open = ref(false);
const frame = ref<HTMLIFrameElement>();

async function launch() {
  open.value = true;
  await nextTick();
  frame.value?.focus();
}
</script>

<template>
  <figure class="landing-frame landing-shot-wide live">
    <div class="live-bar">
      <span class="live-dots" aria-hidden="true"><i /><i /><i /></span>
      <span class="live-title">einfachllm {{ version }} · admin console</span>
      <a :href="withBase('/live/')" target="_blank" rel="noopener">Open full size</a>
    </div>
    <div class="live-stage">
      <iframe v-if="open" ref="frame" :src="withBase('/live/')" title="einfachllm admin console, live preview" />
      <button v-else type="button" class="live-launch" @click="launch">
        <img :src="withBase('/img/ui-dashboard-en.png')" alt="" loading="lazy">
        <span class="landing-btn landing-btn-brand">Launch the live console</span>
      </button>
    </div>
    <figcaption>
      The console from release {{ version }}, running in your browser on
      example data (the demo company Muster AG). No gateway or model is
      connected, so playground answers are samples. Nothing you enter or
      change leaves your browser.
    </figcaption>
  </figure>
</template>
