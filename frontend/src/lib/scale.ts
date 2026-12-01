// Chart scale math, kept out of Chart.tsx so the SVG components stay readable
// and this stays pure (no React, no DOM) — the only part of the charting code
// that is worth reasoning about on its own.

/** The smallest 1/2/2.5/5 x 10^k that is >= `v` (v > 0). */
function niceStep(v: number): number {
  const pow = Math.pow(10, Math.floor(Math.log10(v)));
  const frac = v / pow;
  const step = frac <= 1 ? 1 : frac <= 2 ? 2 : frac <= 2.5 ? 2.5 : frac <= 5 ? 5 : 10;
  return step * pow;
}

/**
 * Value axis for data peaking at `peak`: about `count` intervals of a round
 * 1/2/2.5/5 x 10^k step, with the top of the axis on the first step at or above
 * the peak. Every tick is a multiple of the step, so labels read 0, 2, 4, 6 —
 * not 0, 1.25, 2.5, 3.75, which an integer formatter prints as 0, 1, 3, 4.
 *
 * `integer` (counts: requests, tokens) keeps the step a whole number, so a tiny
 * series never gets fractional ticks that round to duplicate labels.
 */
export function niceAxis(
  peak: number,
  { count = 4, integer = false }: { count?: number; integer?: boolean } = {},
): { max: number; ticks: number[] } {
  const top = Number.isFinite(peak) && peak > 0 ? peak : 1;
  let step = niceStep(top / count);
  // 2.5 is whole only from 25 up; below that a count axis takes the next step.
  if (integer) step = step < 1 ? 1 : step === 2.5 ? 5 : step;
  const n = Math.max(1, Math.ceil(top / step - 1e-9));
  // toPrecision trims float noise (0.1 * 3 = 0.30000000000000004).
  const ticks = Array.from({ length: n + 1 }, (_, i) => Number((i * step).toPrecision(12)));
  return { max: ticks[n], ticks };
}

/**
 * Divisor for a count axis, so its ticks stay short ("250" instead of
 * "250.000.000"): the largest of thousand/million/billion the tick step
 * reaches, so every tick is still a whole or half number in that unit.
 * 1 means the raw counts are short enough as they are.
 */
export function countScale(ticks: readonly number[]): 1 | 1e3 | 1e6 | 1e9 {
  const step = ticks.length > 1 ? ticks[1] - ticks[0] : 0;
  if (step >= 1e9) return 1e9;
  if (step >= 1e6) return 1e6;
  if (step >= 1e4) return 1e3;
  return 1;
}

/**
 * Show every Nth x-label so they never collide.
 *
 * The budget per label is derived from the longest label rather than fixed:
 * a full "2026-09-03 14:00" needs ~110px where "09-03" needs ~40, and a fixed
 * stride sized for the short case overlaps the long one into unreadable mush.
 */
export function labelStride(width: number, labels: readonly string[]): number {
  const n = labels.length;
  if (n <= 1 || width <= 0) return 1;
  const longest = labels.reduce((m, l) => Math.max(m, l.length), 0);
  // ~6.2px per character at the 10px chart font, plus gutter.
  const per = longest * 6.2 + 12;
  return Math.max(1, Math.ceil(n / Math.max(1, Math.floor(width / per))));
}

/** Running offsets for a stack: `out[s][i]` is where series `s` starts at `i`. */
export function stackOffsets(series: number[][]): number[][] {
  const n = series[0]?.length ?? 0;
  const running = new Array<number>(n).fill(0);
  return series.map((values) =>
    values.map((v, i) => {
      const base = running[i];
      running[i] = base + Math.max(0, v);
      return base;
    }),
  );
}

/**
 * Monotone cubic (Fritsch-Carlson) path through `pts`.
 *
 * Deliberately not Catmull-Rom: that overshoots between points, which on a cost
 * or token chart draws a curve dipping below zero between two small values —
 * a spend that never happened. Monotone interpolation cannot overshoot, so the
 * curve stays inside the data's own range.
 */
export function smoothPath(pts: [number, number][]): string {
  const n = pts.length;
  if (n === 0) return "";
  if (n === 1) return `M${pts[0][0]},${pts[0][1]}`;
  if (n === 2) return `M${pts[0][0]},${pts[0][1]} L${pts[1][0]},${pts[1][1]}`;

  // Secant slopes between consecutive points.
  const dx: number[] = [];
  const dy: number[] = [];
  const slope: number[] = [];
  for (let i = 0; i < n - 1; i++) {
    dx.push(pts[i + 1][0] - pts[i][0]);
    dy.push(pts[i + 1][1] - pts[i][1]);
    slope.push(dx[i] === 0 ? 0 : dy[i] / dx[i]);
  }

  // Tangents: average of adjacent secants, zeroed at local extrema so the
  // curve turns without bulging past the point it turns at.
  const m: number[] = [slope[0]];
  for (let i = 1; i < n - 1; i++) {
    m.push(slope[i - 1] * slope[i] <= 0 ? 0 : (slope[i - 1] + slope[i]) / 2);
  }
  m.push(slope[n - 2]);

  // Fritsch-Carlson: clamp each tangent into the circle of radius 3 around the
  // secant it borders. This is the step that makes overshoot impossible.
  for (let i = 0; i < n - 1; i++) {
    if (slope[i] === 0) {
      m[i] = 0;
      m[i + 1] = 0;
      continue;
    }
    const a = m[i] / slope[i];
    const b = m[i + 1] / slope[i];
    const h = Math.hypot(a, b);
    if (h > 3) {
      m[i] = ((3 * a) / h) * slope[i];
      m[i + 1] = ((3 * b) / h) * slope[i];
    }
  }

  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 0; i < n - 1; i++) {
    const c1x = pts[i][0] + dx[i] / 3;
    const c1y = pts[i][1] + (m[i] * dx[i]) / 3;
    const c2x = pts[i + 1][0] - dx[i] / 3;
    const c2y = pts[i + 1][1] - (m[i + 1] * dx[i]) / 3;
    d += ` C${c1x},${c1y} ${c2x},${c2y} ${pts[i + 1][0]},${pts[i + 1][1]}`;
  }
  return d;
}
