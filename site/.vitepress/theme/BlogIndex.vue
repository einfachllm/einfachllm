<script setup lang="ts">
import { computed } from "vue";
import { withBase } from "vitepress";
import { data as posts } from "./posts.data";
import { formatDate } from "./blog-date";

// The post list on /blog/ and /en/blog/, newest first.
const props = withDefaults(defineProps<{ lang?: "de" | "en" }>(), { lang: "de" });
const list = computed(() => posts.filter((p) => p.lang === props.lang));
const empty = computed(() =>
  props.lang === "en" ? "No posts yet." : "Noch keine Beiträge."
);
const more = computed(() => (props.lang === "en" ? "Read more" : "Weiterlesen"));
</script>

<template>
  <ul class="blog-list">
    <li v-for="post in list" :key="post.url" class="blog-item">
      <time :datetime="post.date">{{ formatDate(post.date, lang) }}</time>
      <h2><a :href="withBase(post.url)">{{ post.title }}</a></h2>
      <p v-if="post.description">{{ post.description }}</p>
      <a class="blog-more" :href="withBase(post.url)">{{ more }} →</a>
    </li>
    <li v-if="!list.length" class="blog-empty">{{ empty }}</li>
  </ul>
</template>
