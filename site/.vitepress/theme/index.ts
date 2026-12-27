import DefaultTheme from "vitepress/theme";
import { inBrowser } from "vitepress";
import { defineComponent, h, onMounted, watch } from "vue";
import type { Theme } from "vitepress";
// The landing page's typefaces, served from this site.
import "@fontsource-variable/geist/wght.css";
import "@fontsource-variable/geist-mono/wght.css";
import "./custom.css";
import "./home.css";
import GitHubStar from "./GitHubStar.vue";
import ReleaseUmbrella from "./ReleaseUmbrella.vue";
import BlogIndex from "./BlogIndex.vue";
import BlogPostHeader from "./BlogPostHeader.vue";

/*
 * Scroll reveal for the .landing pages (site/demo.md, site/editions.md).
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

const STAGGER_SELECTOR = ".landing-steps";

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

/*
 * The site used to be German at the root with English under /en/. Old links
 * (bookmarks, search results) land on the 404 page, which GitHub Pages serves
 * for any unknown path; send them to the English page that replaced them.
 */
const GERMAN_HANDBOOK: Record<string, string> = {
  zugang: "access",
  "erste-anfrage": "first-request",
  modelle: "models",
  playground: "playground",
  "kosten-und-limits": "cost-and-limits",
  fehlermeldungen: "errors",
  tools: "tools",
  datenschutz: "data-protection",
};

function legacyTarget(path: string): string | null {
  if (path === "en" || path.startsWith("en/")) return path.slice(3);
  if (path === "editionen" || path === "editionen.html") return "editions";
  const m = /^handbuch(?:\/([\w-]+?)(?:\.html)?)?\/?$/.exec(path);
  if (m) return m[1] ? `handbook/${GERMAN_HANDBOOK[m[1]] ?? ""}` : "handbook/";
  return null;
}

function redirectLegacy(base: string) {
  const { pathname, search, hash } = window.location;
  if (!pathname.startsWith(base)) return;
  const target = legacyTarget(pathname.slice(base.length));
  if (target !== null) window.location.replace(base + target + search + hash);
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
          "nav-bar-content-after": () => h(GitHubStar),
          "nav-screen-content-after": () => h(GitHubStar),
        });
    },
  }),
  enhanceApp({ app, router, siteData }) {
    app.component("ReleaseUmbrella", ReleaseUmbrella);
    app.component("BlogIndex", BlogIndex);
    if (!inBrowser) return;
    redirectLegacy(siteData.value.base);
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
