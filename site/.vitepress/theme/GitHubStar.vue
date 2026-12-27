<script setup lang="ts">
// A link to the repository, where starring is one click: GitHub allows it
// nowhere else. The count is read when the site is built (GITHUB_STARS, set by
// the Pages workflow), so a visitor's browser never contacts GitHub. Without
// it, as in the copy the gateway serves at /docs, the button has no number.
import { computed } from "vue";
import { useData } from "vitepress";
import HomeIcon from "./HomeIcon.vue";

const { theme } = useData();
const stars = computed(() => theme.value.githubStars as number | null);
const count = computed(() =>
  stars.value === null ? "" : new Intl.NumberFormat("en", { notation: "compact" }).format(stars.value)
);
</script>

<template>
  <a class="gh-star" href="https://github.com/einfachllm/einfachllm" target="_blank" rel="noopener">
    <HomeIcon name="star" :size="17" />
    <span>Star on GitHub</span>
    <b v-if="count" :aria-label="`${stars} ${stars === 1 ? 'star' : 'stars'}`">{{ count }}</b>
  </a>
</template>
