<script setup lang="ts">
import { computed } from "vue";
import { useData, withBase } from "vitepress";
import { formatDate } from "./blog-date";

// Date, author and a back link above every blog post (pages under /blog/ or
// /en/blog/ that carry a `date`); nothing on any other page.
const { frontmatter, page, lang } = useData();
const isEn = computed(() => lang.value.startsWith("en"));
const show = computed(
  () => /(^|\/)blog\/.+/.test(page.value.relativePath) &&
    !page.value.relativePath.endsWith("blog/index.md") &&
    !!frontmatter.value.date
);
const date = computed(() => {
  const d = frontmatter.value.date;
  return (d instanceof Date ? d.toISOString() : String(d ?? "")).slice(0, 10);
});
const back = computed(() => withBase(isEn.value ? "/en/blog/" : "/blog/"));
</script>

<template>
  <div v-if="show" class="blog-post-header">
    <a :href="back">← {{ isEn ? "All posts" : "Alle Beiträge" }}</a>
    <p>
      <time :datetime="date">{{ formatDate(date, isEn ? "en" : "de") }}</time>
      <template v-if="frontmatter.author"> · {{ frontmatter.author }}</template>
    </p>
  </div>
</template>
