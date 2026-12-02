import { createContentLoader } from "vitepress";

/*
 * Blog posts: every markdown file under site/blog/ except the index. A post needs `title` and `date`
 * in its frontmatter; `draft: true` keeps it out of the listing (the page
 * itself still builds, so a draft can be previewed by its URL).
 */

export interface Post {
  url: string;
  title: string;
  date: string;
  description: string;
  author: string;
}

declare const data: Post[];
export { data };

export default createContentLoader("blog/*.md", {
  transform(raw): Post[] {
    return raw
      .filter((p) => !/\/blog\/(index)?$/.test(p.url) && !p.frontmatter.draft)
      .map((p) => ({
        url: p.url,
        title: String(p.frontmatter.title ?? ""),
        date: toIsoDate(p.frontmatter.date),
        description: String(p.frontmatter.description ?? ""),
        author: String(p.frontmatter.author ?? ""),
      }))
      .sort((a, b) => b.date.localeCompare(a.date));
  },
});

function toIsoDate(v: unknown): string {
  return (v instanceof Date ? v.toISOString() : String(v ?? "")).slice(0, 10);
}
