/** "2026-12-01" → "1. Dezember 2026" / "December 1, 2026"; UTC so the build and the browser agree. */
export function formatDate(iso: string, lang: "de" | "en"): string {
  const d = new Date(`${iso}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString(lang === "en" ? "en-US" : "de-DE", {
    year: "numeric",
    month: "long",
    day: "numeric",
    timeZone: "UTC",
  });
}
