import DefaultTheme from "vitepress/theme";
import { inBrowser } from "vitepress";
import { defineComponent, h, onMounted, watch } from "vue";
import type { Theme } from "vitepress";
import "./custom.css";
import UmbrellaViz from "./UmbrellaViz.vue";
import BlogIndex from "./BlogIndex.vue";
import BlogPostHeader from "./BlogPostHeader.vue";

/*
 * Scroll reveal for the landing pages (site/index.md and site/en/index.md).
 * The markup stays plain HTML — no Vue wrappers, no per-page script — so the
 * static render is the same document as the hydrated one. An IntersectionObserver
 * adds .landing-in as elements enter the viewport. The hidden state lives only
 * under .js (set here, client-side only), so without JavaScript nothing is
 * hidden, and a page that mounts before the hooks fire is caught by the
 * Layout wrapper's onMounted below.
 */

const REVEAL_SELECTOR = [
  ".landing-hero",
  ".landing-section",
  ".landing-cta",
].join(", ");

const STAGGER_SELECTOR = ".landing-grid, .landing-steps, .landing-features";

let observer: IntersectionObserver | null = null;

function setupReveal(root: HTMLElement) {
  observer?.disconnect();
  observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("landing-in");
          observer?.unobserve(entry.target);
        }
      }
    },
    // Fire slightly before the element is fully on screen so the motion reads
    // as a rise-in, not a pop-in at the fold.
    { rootMargin: "0px 0px -8% 0px", threshold: 0.08 }
  );

  // Elements above the fold fire on the first frame, so the hero animates in
  // on load while the rest rise as they scroll into view.
  for (const el of root.querySelectorAll(REVEAL_SELECTOR)) {
    el.classList.add("landing-reveal");
    observer.observe(el);
  }
  for (const el of root.querySelectorAll(STAGGER_SELECTOR)) {
    el.classList.add("landing-reveal", "landing-reveal-stagger");
    observer.observe(el);
  }
}

function teardownReveal() {
  observer?.disconnect();
  observer = null;
}

function runReveal() {
  if (!inBrowser) return;
  const landing = document.querySelector<HTMLElement>(".landing");
  if (landing) setupReveal(landing);
  else teardownReveal();
}

const theme: Theme = {
  extends: DefaultTheme,
  Layout: defineComponent({
    name: "LandingRevealLayout",
    setup(props, ctx) {
      onMounted(runReveal);
      return () =>
        h(DefaultTheme.Layout as any, props, {
          ...ctx.slots,
          "doc-before": () => h(BlogPostHeader),
        });
    },
  }),
  enhanceApp({ app, router }) {
    app.component("UmbrellaViz", UmbrellaViz);
    app.component("BlogIndex", BlogIndex);
    if (!inBrowser) return;
    document.documentElement.classList.add("js");
    // Route data changes on every SPA navigation; the page component is
    // patched in the same flush, so observe it and set up on the next frame.
    watch(
      () => router.route.data,
      () => requestAnimationFrame(runReveal)
    );
  },
};

export default theme;
