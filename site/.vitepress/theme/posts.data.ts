import { createContentLoader } from "vitepress";

/*
 * Blog posts: every markdown file under site/blog/ (German) and
 * site/en/blog/ (English) except the index. A post needs `title` and `date`
 * in its frontmatter; `draft: true` keeps it out of the listing (the page
 * itself still builds, so a draft can be previewed by its URL).
 */

export interface Post {
  url: string;
  title: string;
  date: string;
  description: string;
  author: string;
  lang: "de" | "en";
}

declare const data: Post[];
export { data };

export default createContentLoader(["blog/*.md", "en/blog/*.md"], {
  transform(raw): Post[] {
    return raw
      .filter((p) => !/\/blog\/(index)?$/.test(p.url) && !p.frontmatter.draft)
      .map((p) => ({
        url: p.url,
        title: String(p.frontmatter.title ?? ""),
        date: toIsoDate(p.frontmatter.date),
        description: String(p.frontmatter.description ?? ""),
        author: String(p.frontmatter.author ?? ""),
        lang: p.url.startsWith("/en/") ? ("en" as const) : ("de" as const),
      }))
      .sort((a, b) => b.date.localeCompare(a.date));
  },
});

function toIsoDate(v: unknown): string {
  return (v instanceof Date ? v.toISOString() : String(v ?? "")).slice(0, 10);
}
