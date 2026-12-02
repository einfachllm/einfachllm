<script setup lang="ts">
import { computed } from "vue";
import { useData, withBase } from "vitepress";
import { formatDate } from "./blog-date";

// Date, author and a back link above every blog post (pages under /blog/
// that carry a `date`); nothing on any other page.
const { frontmatter, page } = useData();
const show = computed(
  () => /(^|\/)blog\/.+/.test(page.value.relativePath) &&
    !page.value.relativePath.endsWith("blog/index.md") &&
    !!frontmatter.value.date
);
const date = computed(() => {
  const d = frontmatter.value.date;
  return (d instanceof Date ? d.toISOString() : String(d ?? "")).slice(0, 10);
});
const back = withBase("/blog/");
</script>

<template>
  <div v-if="show" class="blog-post-header">
    <a :href="back">← All posts</a>
    <p>
      <time :datetime="date">{{ formatDate(date) }}</time>
      <template v-if="frontmatter.author"> · {{ frontmatter.author }}</template>
    </p>
  </div>
</template>
