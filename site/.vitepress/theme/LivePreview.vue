<script setup lang="ts">
// The admin console in a browser frame: a screenshot per page, and, on the
// public site, the released console itself. That is a page of its own under
// live/ (site/scripts/live-preview); it loads on click, so the landing page
// stays light and an iframe never catches the scroll unasked.
import { computed, nextTick, ref } from "vue";
import { useData, withBase } from "vitepress";

const PAGES = [
  ["Dashboard", "ui-dashboard-en"],
  ["Playground", "ui-playground-en"],
  ["Teams", "ui-admin-teams-en"],
  ["Keys", "ui-admin-keys-en"],
  ["Models", "ui-admin-models-en"],
  ["Policies", "ui-admin-policies-en"],
  ["Audit", "ui-admin-audit-en"],
  ["Compliance", "ui-admin-compliance-en"],
];

const { theme } = useData();
const version = computed(() => theme.value.livePreview as string);
const picked = ref(0);
const open = ref(false);
const frame = ref<HTMLIFrameElement>();

async function launch() {
  open.value = true;
  await nextTick();
  frame.value?.focus();
}
</script>

<template>
  <figure class="home-console">
    <div class="home-window">
      <div class="home-bar">
        <span class="home-dots" aria-hidden="true"><i /><i /><i /></span>
        <span v-if="open" class="home-bar-title">einfachllm {{ version }} · admin console</span>
        <div v-else class="home-tabs" role="group" aria-label="Console page">
          <button v-for="([label], i) in PAGES" :key="label" type="button" :aria-pressed="i === picked" @click="picked = i">
            {{ label }}
          </button>
        </div>
        <a v-if="version" class="home-bar-link" :href="withBase('/live/')" target="_blank" rel="noopener">Open full size</a>
      </div>
      <iframe v-if="open" ref="frame" :src="withBase('/live/')" title="einfachllm admin console, live preview" />
      <template v-else>
        <div class="home-shot">
          <img :src="withBase(`/img/${PAGES[picked][1]}.png`)" loading="lazy"
               :alt="`einfachllm console, ${PAGES[picked][0]} page with example data`">
        </div>
        <button v-if="version" type="button" class="home-btn home-btn-dark home-launch" @click="launch">
          Launch the live console
        </button>
      </template>
    </div>
    <figcaption v-if="version">
      The console from release {{ version }}, running in your browser on
      example data (the demo company Muster AG). No gateway or model is
      connected, so playground answers are samples. Nothing you enter or
      change leaves your browser.
    </figcaption>
    <figcaption v-else>Example data (the demo company Muster AG).</figcaption>
  </figure>
</template>
