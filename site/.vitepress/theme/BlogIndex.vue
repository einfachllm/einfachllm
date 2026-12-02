<script setup lang="ts">
import { withBase } from "vitepress";
import { data as posts } from "./posts.data";
import { formatDate } from "./blog-date";

// The post list on /blog/, newest first.
</script>

<template>
  <ul class="blog-list">
    <li v-for="post in posts" :key="post.url" class="blog-item">
      <time :datetime="post.date">{{ formatDate(post.date) }}</time>
      <h2><a :href="withBase(post.url)">{{ post.title }}</a></h2>
      <p v-if="post.description">{{ post.description }}</p>
      <a class="blog-more" :href="withBase(post.url)">Read more →</a>
    </li>
    <li v-if="!posts.length" class="blog-empty">No posts yet.</li>
  </ul>
</template>
