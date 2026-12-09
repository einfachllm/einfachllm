import { useEffect, useId, useMemo, useRef } from "react";
import type { PublicModel, PublicProvider, PublicRegionLatency } from "../api";
import { useT } from "../lib/i18n";
import { OPENABLE_REGIONS, regionLabelKey } from "../lib/regions";

// The login page's world map (with `access.login.model_catalog`): where this
// gateway's models run, continent by continent. A region is drawn open when
// the deployment default (`governance.open_regions`) opens it, restricted when
// it is reachable only for an organization that opens it itself — the page
// knows no organization, so it never claims more than that.
//
// Provider names appear only when the operator also opted into
// `access.login.show_providers` (the catalog then names them); without it
// each continent with models gets one unnamed station. Requests are drawn
// leaving the gateway in Europe: to an open region they arrive and are
// answered, to a restricted one they are stopped at the region check.
//
// Colours come from the theme variables, reduced motion draws one still
// frame, a hidden tab stops the animation. Clicking a continent (or a chip)
// selects it; the catalog below follows the selection.

type Lon = number;
type Lat = number;
type LL = [Lon, Lat];

// Rough continent outlines, [lon, lat]. Decorative, not a survey.
const POLY: Record<string, LL[][]> = {
  north_america: [
    [[-165, 68], [-140, 70], [-95, 75], [-75, 72], [-62, 60], [-55, 50], [-66, 44], [-80, 31], [-81, 25], [-97, 22], [-92, 16], [-83, 9], [-78, 8], [-88, 14], [-105, 20], [-117, 32], [-124, 40], [-125, 49], [-135, 58], [-152, 60], [-166, 61]],
    [[-52, 82], [-20, 81], [-22, 70], [-43, 60], [-55, 70]],
  ],
  south_america: [
    [[-80, 10], [-62, 11], [-50, 1], [-35, -6], [-39, -16], [-48, -26], [-58, -35], [-65, -42], [-69, -55], [-75, -48], [-72, -30], [-71, -18], [-81, -5]],
  ],
  eu: [
    [[-10, 36], [-9, 43], [-2, 44], [-4, 48], [-1, 50], [5, 53], [8, 57], [5, 62], [15, 69], [28, 71], [40, 68], [46, 60], [50, 50], [40, 46], [30, 45], [27, 41], [22, 37], [15, 38], [12, 44], [7, 44], [3, 42], [-5, 36]],
    [[-6, 50], [2, 51], [-1, 58], [-6, 58]],
  ],
  africa: [
    [[-17, 21], [-10, 30], [-5, 36], [10, 37], [20, 32], [32, 31], [35, 28], [43, 12], [51, 12], [42, -1], [40, -15], [35, -25], [28, -34], [18, -34], [12, -17], [9, -1], [5, 5], [-8, 4], [-17, 14]],
  ],
  asia: [
    [[40, 68], [70, 73], [110, 77], [140, 72], [180, 68], [180, 64], [160, 60], [140, 52], [130, 42], [122, 40], [122, 30], [110, 20], [108, 10], [103, 1], [98, 8], [92, 21], [80, 10], [77, 8], [72, 20], [60, 25], [57, 22], [52, 17], [43, 12], [35, 28], [36, 36], [28, 41], [40, 46], [50, 50], [46, 60]],
    [[95, 5], [106, -6], [120, -9], [141, -8], [132, -2], [118, 4], [105, 2]],
    [[130, 31], [142, 44], [141, 36], [135, 34]],
  ],
  oceania: [
    [[114, -22], [130, -12], [142, -11], [153, -25], [150, -37], [140, -38], [130, -32], [115, -34]],
    [[167, -46], [178, -38], [174, -42]],
  ],
};

// Where a continent's stations stand, in order: places with data centres,
// assigned to providers by their sorted id. More providers than spots reuse
// them with a small offset.
const SPOTS: Record<string, LL[]> = {
  // Away from the gateway's own mark in central Europe first.
  eu: [[-6.3, 53.3], [-3.7, 40.4], [17.6, 60.6], [2.35, 48.85], [12.5, 41.9], [26, 44.4], [8.7, 50.1]],
  north_america: [[-77.5, 39], [-122.4, 37.8], [-97, 32.8], [-79.4, 43.7], [-99.1, 19.4], [-118, 45.6]],
  south_america: [[-46.6, -23.5], [-70.6, -33.4], [-58.4, -34.6], [-74, 4.7]],
  asia: [[139.7, 35.7], [103.8, 1.35], [120.2, 30.3], [72.9, 19.1], [126.9, 37.5], [55.3, 25.2]],
  oceania: [[151.2, -33.9], [144.9, -37.8], [174.8, -36.8]],
  africa: [[18.4, -33.9], [28, -26.2], [3.4, 6.5], [31.2, 30]],
};

// The gateway: an EU deployment, drawn in central Europe.
const HOME: LL = [13.4, 52.5];
const WORLD = { cx: 0, cy: 12, z: 1 };

type Station = {
  name: string | null;
  region: string;
  at: LL | null;
  weight: number;
  slot: number;
  latencyMs: number | null;
};
type Dot = { lon: number; lat: number; id: string; j: number };

function fmtLatency(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`;
}

function inPoly(lon: number, lat: number, poly: LL[]) {
  let c = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    if (yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi) c = !c;
  }
  return c;
}

// Land as a halftone in map space, so it stays put while the camera moves.
function buildDots() {
  const dots: Dot[] = [];
  const bbox: Record<string, [number, number, number, number]> = {};
  for (let lat = 79; lat > -56; lat -= 2.1) {
    for (let lon = -168; lon < 180; lon += 2.1) {
      for (const id in POLY) {
        if (POLY[id].some((p) => inPoly(lon, lat, p))) {
          const n = Math.sin(lon * 12.9898 + lat * 78.233) * 43758.5453;
          dots.push({ lon, lat, id, j: 0.75 + 0.5 * (n - Math.floor(n)) });
          const b = bbox[id] ?? (bbox[id] = [999, -999, 999, -999]);
          b[0] = Math.min(b[0], lon);
          b[1] = Math.max(b[1], lon);
          b[2] = Math.min(b[2], lat);
          b[3] = Math.max(b[3], lat);
          break;
        }
      }
    }
  }
  return { dots, bbox };
}

/** The stations the map draws: one per named provider, or one per continent
 * that serves a model when the catalog names no providers. */
export function mapStations(
  models: PublicModel[],
  providers: PublicProvider[] | undefined,
  regions?: PublicRegionLatency[],
): Station[] {
  const regionLatency = new Map<string, number | null>(
    (regions ?? []).map((r) => [r.region, r.latency_ms ?? null]),
  );
  const used: Record<string, number> = {};
  const place = (region: string): LL | null => {
    if (region === "local") return null;
    const spots = SPOTS[region];
    if (!spots) return null;
    const i = used[region] ?? 0;
    used[region] = i + 1;
    const [lon, lat] = spots[i % spots.length];
    const lap = Math.floor(i / spots.length);
    return [lon + lap * 3, lat - lap * 2];
  };
  if (providers) {
    const slots: Record<string, number> = {};
    return [...providers]
      .filter((p) => (OPENABLE_REGIONS as readonly string[]).includes(p.region))
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((p) => ({
        name: p.id,
        region: p.region,
        at: place(p.region),
        weight: models.filter((m) => m.providers?.includes(p.id)).length,
        slot: (slots[p.region] = (slots[p.region] ?? -1) + 1),
        latencyMs: p.latency_ms ?? null,
      }));
  }
  return OPENABLE_REGIONS.filter((r) => models.some((m) => m.regions.includes(r))).map((r) => ({
    name: null,
    region: r,
    at: place(r),
    weight: models.filter((m) => m.regions.includes(r)).length,
    slot: 0,
    latencyMs: regionLatency.get(r) ?? null,
  }));
}

export function LoginMap({
  models,
  providers,
  regions,
  openRegions,
  selected,
  onSelect,
}: {
  models: PublicModel[];
  // Present only with access.login.show_providers.
  providers?: PublicProvider[];
  regions?: PublicRegionLatency[];
  openRegions: string[];
  selected: string | null;
  onSelect: (region: string | null) => void;
}) {
  const t = useT();
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const stations = useMemo(() => mapStations(models, providers, regions), [models, providers, regions]);
  const counts = useMemo(() => {
    const n: Record<string, number> = {};
    for (const r of OPENABLE_REGIONS) n[r] = models.filter((m) => m.regions.includes(r)).length;
    return n;
  }, [models]);

  // The drawing loop reads the latest props through this ref, so a new
  // selection or catalog never restarts the animation.
  const live = useRef({ stations, open: openRegions, selected, onSelect, onPrem: t("region.local") });
  live.current = { stations, open: openRegions, selected, onSelect, onPrem: t("region.local") };
  const select = useRef<(id: string | null) => void>(() => {});

  useEffect(() => {
    const canvas = canvasRef.current;
    const context = canvas?.getContext("2d");
    if (!canvas || !context) return;
    const ctx: CanvasRenderingContext2D = context;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const { dots, bbox } = buildDots();
    const color = { accent: "", accent2: "", line: "", grid: "", muted: "", ink: "", bg: "", mono: "" };
    const readColors = () => {
      const cs = getComputedStyle(document.documentElement);
      const v = (name: string) => cs.getPropertyValue(name).trim();
      color.accent = v("--color-accent") || "#0088b0";
      color.accent2 = v("--color-accent2") || "#d6006c";
      color.line = v("--color-slate-300") || "#bab6b6";
      color.grid = v("--color-slate-200") || "#d7d3d3";
      color.muted = v("--color-slate-500") || "#7d7979";
      color.ink = v("--color-slate-900") || "#201e1d";
      color.bg = v("--color-slate-50") || "#f3f2f2";
      color.mono = v("--font-mono") || "ui-monospace, monospace";
    };
    readColors();

    let W = 0;
    let H = 0;
    let s0 = 1;
    let top = 56;
    const cam = { ...WORLD };
    let goal = { ...WORLD };
    let hover: string | null = null;
    let raf = 0;
    let t0 = 0;
    let now = 0;
    let lastSpawn = 0;
    let lastSonar = 0;
    type Packet = { s: Station; t: number; v: number; dead?: boolean };
    type Reply = { s: Station; t: number; v: number; err?: boolean };
    type Flash = { s: Station; t: number; bad: boolean; life: number };
    let packets: Packet[] = [];
    let replies: Reply[] = [];
    let flashes: Flash[] = [];
    let sonar: number[] = [];

    const isOpen = (region: string) => live.current.open.includes(region);
    const proj = (lon: number, lat: number): [number, number] => {
      const k = s0 * cam.z;
      return [W / 2 + (lon - cam.cx) * k, (H + top) / 2 - (lat - cam.cy) * k];
    };
    const localInset = () => {
      const local = live.current.stations.filter((s) => s.region === "local");
      const named = local.filter((s) => s.name);
      if (!named.length) {
        ctx.font = `600 11px ${color.mono}`;
        const w = Math.max(88, Math.ceil(ctx.measureText(live.current.onPrem).width) + 40);
        return { x: 16, y: H - 46, w, h: 30 };
      }
      if (named.length === 1) return { x: 16, y: H - 68, w: 150, h: 52 };
      return { x: 16, y: H - 90, w: 170, h: 74 };
    };
    const end = (s: Station): [number, number] => {
      if (s.at) return proj(s.at[0], s.at[1]);
      const box = localInset();
      const named = live.current.stations.some((st) => st.region === "local" && st.name);
      if (!named) return [box.x + 16, box.y + box.h / 2];
      return [box.x + 20, box.y + 34 + Math.min(s.slot, 1) * 22];
    };
    const route = (s: Station, t: number, back = false): [number, number] => {
      const a = proj(HOME[0], HOME[1]);
      const b = end(s);
      const dist = Math.hypot(b[0] - a[0], b[1] - a[1]);
      const bend = s.at ? (back ? 0.2 : 0.3) : back ? -0.06 : -0.12;
      const cx = (a[0] + b[0]) / 2;
      const cy = (a[1] + b[1]) / 2 - dist * bend;
      const u = 1 - t;
      return [u * u * a[0] + 2 * u * t * cx + t * t * b[0], u * u * a[1] + 2 * u * t * cy + t * t * b[1]];
    };

    const focusOn = (id: string | null) => {
      if (!id || id === "local" || !bbox[id] || !W) {
        goal = { ...WORLD };
      } else {
        const b = bbox[id];
        const dl = b[1] - b[0] + 16;
        const dt = b[3] - b[2] + 14;
        const z = Math.max(1, Math.min(3.6, Math.min((W - 40) / (dl * s0), (H - top - 84) / (dt * s0))));
        goal = { cx: (b[0] + b[1]) / 2, cy: (b[2] + b[3]) / 2, z };
      }
      if (reduce) {
        Object.assign(cam, goal);
        draw();
      }
    };
    select.current = focusOn;

    const layout = () => {
      const box = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      W = box.width;
      H = box.height;
      if (!W || !H) return;
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      // The chips may wrap onto a second row: the land starts below them.
      const chips = canvas.parentElement?.querySelector("[role=group]")?.getBoundingClientRect();
      top = chips ? chips.bottom - box.top + 6 : 56;
      s0 = Math.min((W - 24) / 330, (H - top - 24) / 125);
      focusOn(live.current.selected);
      if (reduce) {
        Object.assign(cam, goal);
        draw();
      }
    };

    const hit = (e: MouseEvent): string | null => {
      if (!W) return null;
      const b = canvas.getBoundingClientRect();
      const x = e.clientX - b.left;
      const y = e.clientY - b.top;
      if (y < top) return null;
      const box = localInset();
      if (x >= box.x && x <= box.x + box.w && y >= box.y && y <= box.y + box.h) {
        return live.current.stations.some((s) => s.region === "local") ? "local" : null;
      }
      for (const s of live.current.stations) {
        if (!s.at) continue;
        const [px, py] = proj(s.at[0], s.at[1]);
        if ((px - x) ** 2 + (py - y) ** 2 < 144) return s.region;
      }
      let best: string | null = null;
      let bd = Math.max(81, (s0 * cam.z * 2.4) ** 2);
      for (const d of dots) {
        const [dx, dy] = proj(d.lon, d.lat);
        const dd = (dx - x) ** 2 + (dy - y) ** 2;
        if (dd < bd) {
          bd = dd;
          best = d.id;
        }
      }
      return best;
    };

    const spawn = () => {
      const st = live.current.stations;
      if (!st.length) return;
      const w = st.map((s) => s.weight + (isOpen(s.region) ? 1.5 : 0.5));
      let r = Math.random() * w.reduce((a, b) => a + b, 0);
      let i = 0;
      while (i < w.length - 1 && r > w[i]) {
        r -= w[i];
        i++;
      }
      packets.push({ s: st[i], t: 0, v: 0.006 + Math.random() * 0.004 });
    };

    const step = () => {
      cam.cx += (goal.cx - cam.cx) * 0.07;
      cam.cy += (goal.cy - cam.cy) * 0.07;
      cam.z += (goal.z - cam.z) * 0.07;
      const home = proj(HOME[0], HOME[1]);
      for (const k of packets) {
        k.t = Math.min(1, k.t + k.v);
        const [x, y] = route(k.s, k.t);
        const [endX, endY] = route(k.s, 1);
        const rejectDist = Math.min(34, Math.hypot(endX - home[0], endY - home[1]) * 0.5);
        if (!isOpen(k.s.region) && (Math.hypot(x - home[0], y - home[1]) > rejectDist || k.t >= 0.5)) {
          k.dead = true;
          flashes.push({ s: k.s, t: k.t, bad: true, life: 70 });
          replies.push({ s: k.s, t: k.t, v: 0.03, err: true });
        } else if (isOpen(k.s.region) && k.t >= 1) {
          k.dead = true;
          flashes.push({ s: k.s, t: 1, bad: false, life: 34 });
          replies.push({ s: k.s, t: 1, v: 0.006 + Math.random() * 0.003 });
        }
      }
      packets = packets.filter((k) => !k.dead);
      for (const r of replies) r.t -= r.v;
      replies = replies.filter((r) => r.t > 0);
      for (const f of flashes) f.life--;
      flashes = flashes.filter((f) => f.life > 0);
      sonar = sonar.map((s) => s + 1).filter((s) => s < 110);
    };

    const path = (s: Station, back: boolean, frac: number) => {
      const n = Math.max(1, Math.round(48 * frac));
      ctx.beginPath();
      for (let k = 0; k <= n; k++) {
        const [x, y] = route(s, k / 48, back);
        if (k) ctx.lineTo(x, y);
        else ctx.moveTo(x, y);
      }
      ctx.stroke();
    };

    const tag = (x: number, y: number, text: string, col: string, align: "left" | "right" | "center") => {
      ctx.font = `600 11px ${color.mono}`;
      const w = ctx.measureText(text).width;
      const lx = align === "center" ? x - w / 2 : align === "right" ? x - w : x;
      ctx.globalAlpha = 0.9;
      ctx.fillStyle = color.bg;
      ctx.fillRect(lx - 4, y - 11, w + 8, 15);
      ctx.globalAlpha = 1;
      ctx.textAlign = "left";
      ctx.fillStyle = col;
      ctx.fillText(text, lx, y);
    };

    function draw() {
      if (!W || !H) return;
      const { stations: st, selected: sel } = live.current;
      const z = cam.z;
      const intro = reduce ? 1 : Math.min(1, (now - t0) / 1400);
      ctx.clearRect(0, 0, W, H);
      ctx.lineWidth = 1;
      ctx.fillStyle = color.grid;
      ctx.globalAlpha = 0.6;
      for (let x = 12; x < W; x += 24) for (let y = 12; y < H; y += 24) ctx.fillRect(x, y, 1, 1);
      const has = new Set(st.map((s) => s.region));
      const col = (id: string) => (!has.has(id) ? color.line : isOpen(id) ? color.accent : color.accent2);

      const base = 1.15 * Math.pow(z, 0.85);
      for (const d of dots) {
        const [x, y] = proj(d.lon, d.lat);
        if (x < -6 || y < -6 || x > W + 6 || y > H + 6) continue;
        const on = sel ? d.id === sel : true;
        ctx.globalAlpha = sel ? (on ? 0.95 : 0.22) : d.id === hover ? 0.95 : 0.6;
        ctx.fillStyle = col(d.id);
        ctx.beginPath();
        ctx.arc(x, y, base * d.j * (on && sel ? 1.25 : 1), 0, Math.PI * 2);
        ctx.fill();
      }
      const home = proj(HOME[0], HOME[1]);
      for (const s of sonar) {
        ctx.strokeStyle = color.accent;
        ctx.globalAlpha = (1 - s / 110) * 0.35;
        ctx.beginPath();
        ctx.arc(home[0], home[1], 8 + s * 1.6, 0, Math.PI * 2);
        ctx.stroke();
      }
      // Routes: a glow under open ones, a dashed magenta line to restricted ones.
      for (const s of st) {
        const o = isOpen(s.region);
        const focus = !sel || s.region === sel;
        if (o) {
          ctx.strokeStyle = color.accent;
          ctx.globalAlpha = focus ? 0.12 : 0.04;
          ctx.lineWidth = 6;
          path(s, false, intro);
          ctx.lineWidth = 1.3;
          ctx.globalAlpha = focus ? 0.55 : 0.18;
          path(s, false, intro);
          ctx.lineWidth = 1;
          ctx.globalAlpha = focus ? 0.3 : 0.1;
          ctx.setLineDash([2, 3]);
          path(s, true, intro);
          ctx.setLineDash([]);
          if (intro >= 0.99 && s.latencyMs != null) {
            const [mx, my] = route(s, 0.5);
            ctx.globalAlpha = focus ? 0.9 : 0.35;
            tag(mx, my - 4, fmtLatency(s.latencyMs), color.muted, "center");
          }
        } else {
          ctx.strokeStyle = color.accent2;
          ctx.globalAlpha = focus ? 0.5 : 0.2;
          ctx.setLineDash([3, 4]);
          path(s, false, intro);
          ctx.setLineDash([]);
        }
      }
      // On-prem: an inset, because it is no place on the map.
      const local = st.filter((s) => s.region === "local");
      if (local.length) {
        const box = localInset();
        const named = local.filter((s) => s.name);
        const dim = sel && sel !== "local" ? 0.55 : 1;
        ctx.globalAlpha = dim;
        ctx.fillStyle = color.ink;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(box.x, box.y, box.w, box.h, 8);
        else ctx.rect(box.x, box.y, box.w, box.h);
        ctx.fill();
        if (sel === "local") {
          ctx.strokeStyle = color.accent;
          ctx.lineWidth = 2;
          ctx.stroke();
          ctx.lineWidth = 1;
        }
        ctx.fillStyle = color.bg;
        ctx.textAlign = "left";
        ctx.font = `600 11px ${color.mono}`;
        if (!named.length) {
          const [x, y] = end(local[0]);
          ctx.beginPath();
          ctx.arc(x, y, 4, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillText(live.current.onPrem, x + 12, y + 4);
        } else {
          ctx.fillText(live.current.onPrem, box.x + 12, box.y + 18);
          const shown = named.slice(0, 2);
          shown.forEach((s, i) => {
            const [x, y] = end(s);
            ctx.beginPath();
            ctx.arc(x, y, 4, 0, Math.PI * 2);
            ctx.fill();
            const more = i === 1 && named.length > 2 ? ` +${named.length - 2}` : "";
            ctx.fillText(`${s.name}${more}`, x + 12, y + 4);
          });
        }
      }
      ctx.globalAlpha = 1;
      // The region check around the gateway, and the gateway's umbrella.
      ctx.strokeStyle = color.accent;
      ctx.globalAlpha = 0.75;
      ctx.lineWidth = 1.5;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.arc(home[0], home[1], 34, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.lineWidth = 1;
      const [gx, gy] = home;
      ctx.globalAlpha = 1;
      ctx.fillStyle = color.bg;
      ctx.beginPath();
      ctx.arc(gx, gy, 15, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = color.accent;
      ctx.beginPath();
      ctx.moveTo(gx - 12, gy);
      ctx.quadraticCurveTo(gx, gy - 19, gx + 12, gy);
      ctx.quadraticCurveTo(gx, gy - 5, gx - 12, gy);
      ctx.fill();
      ctx.strokeStyle = "#c88a2b";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(gx, gy - 3);
      ctx.lineTo(gx, gy + 8);
      ctx.arc(gx - 3, gy + 8, 3, 0, Math.PI);
      ctx.stroke();
      ctx.lineWidth = 1;
      // Stations, with the provider's name where the catalog gives one.
      const secs = now / 1000;
      for (const s of st) {
        if (!s.at) continue;
        const [x, y] = proj(s.at[0], s.at[1]);
        const o = isOpen(s.region);
        const focus = !sel || s.region === sel;
        ctx.fillStyle = o ? color.accent : color.accent2;
        ctx.globalAlpha = focus ? 0.25 : 0.08;
        ctx.beginPath();
        ctx.arc(x, y, 9 + 2 * Math.sin(secs * 2 + x), 0, Math.PI * 2);
        ctx.fill();
        ctx.globalAlpha = focus ? 1 : 0.4;
        ctx.beginPath();
        ctx.arc(x, y, 4.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = color.bg;
        ctx.beginPath();
        ctx.arc(x, y, 1.8, 0, Math.PI * 2);
        ctx.fill();
        if (!s.name || !focus) continue;
        const crowd = st.filter((q) => q.at && q.region === s.region).length > 1;
        if (sel ? z > 1.3 : !crowd) {
          // Away from the gateway's mark, so a name never crosses its ring.
          const right = x >= proj(HOME[0], HOME[1])[0];
          tag(right ? x + 14 : x - 14, y + (s.slot > 1 ? 14 : -2), s.name, o ? color.ink : color.accent2, right ? "left" : "right");
        }
      }
      // World view: a continent with several providers gets one callout
      // above its stations, naming them.
      if (!sel && z < 1.3) {
        for (const region of OPENABLE_REGIONS) {
          const ps = st.filter((q) => q.at && q.name && q.region === region);
          if (ps.length < 2) continue;
          let mx = 0;
          let my = 0;
          for (const q of ps) {
            const e = proj(q.at![0], q.at![1]);
            mx += e[0] / ps.length;
            my += e[1] / ps.length;
          }
          const names = ps.map((q) => q.name).join(", ");
          const label = names.length > 48 ? `${names.slice(0, 46)}…` : names;
          const ty = Math.max(70, my - 46);
          ctx.strokeStyle = isOpen(region) ? color.accent : color.accent2;
          ctx.globalAlpha = 0.6;
          ctx.beginPath();
          ctx.moveTo(mx, ty + 4);
          ctx.lineTo(mx, my - 6);
          ctx.stroke();
          tag(Math.min(W - 12, Math.max(12, mx)), ty, label, isOpen(region) ? color.ink : color.accent2, "center");
        }
      }
      // Requests out, answers back, refusals.
      for (const k of packets) {
        const [x, y] = route(k.s, k.t);
        ctx.globalAlpha = 1;
        ctx.fillStyle = isOpen(k.s.region) ? color.accent : color.accent2;
        ctx.beginPath();
        ctx.arc(x, y, 2.8, 0, Math.PI * 2);
        ctx.fill();
      }
      for (const r of replies) {
        if (r.err) {
          const [x, y] = route(r.s, r.t);
          ctx.fillStyle = color.accent2;
          ctx.globalAlpha = 0.9;
          ctx.beginPath();
          ctx.arc(x, y, 2.4, 0, Math.PI * 2);
          ctx.fill();
          continue;
        }
        for (let k = 0; k < 5; k++) {
          const tk = r.t + k * 0.03;
          if (tk > 1) break;
          const [x, y] = route(r.s, tk, true);
          ctx.globalAlpha = 0.9 - k * 0.17;
          ctx.fillStyle = color.accent;
          ctx.beginPath();
          ctx.arc(x, y, 1.8, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      for (const f of flashes) {
        const [x, y] = route(f.s, f.t);
        const k = Math.max(0, f.life / 70);
        ctx.strokeStyle = f.bad ? color.accent2 : color.accent;
        ctx.globalAlpha = Math.min(1, k);
        ctx.beginPath();
        ctx.arc(x, y, 4 + (1 - k) * 14, 0, Math.PI * 2);
        ctx.stroke();
        if (f.bad) {
          ctx.beginPath();
          ctx.moveTo(x - 4, y - 4);
          ctx.lineTo(x + 4, y + 4);
          ctx.moveTo(x + 4, y - 4);
          ctx.lineTo(x - 4, y + 4);
          ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
    }

    const frame = (ts: number) => {
      if (!t0) t0 = ts;
      now = ts;
      if (ts - lastSpawn > 230) {
        spawn();
        lastSpawn = ts;
      }
      if (ts - lastSonar > 2600) {
        sonar.push(0);
        lastSonar = ts;
      }
      step();
      draw();
      raf = requestAnimationFrame(frame);
    };
    const start = () => {
      if (!raf && !reduce && !document.hidden) raf = requestAnimationFrame(frame);
    };
    const onVisibility = () => {
      if (document.hidden) {
        cancelAnimationFrame(raf);
        raf = 0;
      } else start();
    };
    const onClick = (e: MouseEvent) => {
      const id = hit(e);
      live.current.onSelect(live.current.selected === id ? null : id);
    };
    const onMove = (e: MouseEvent) => {
      hover = hit(e);
      canvas.style.cursor = hover ? "pointer" : "default";
      if (reduce) draw();
    };
    const theme = new MutationObserver(() => {
      readColors();
      if (reduce) draw();
    });
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "class"] });
    const resize = new ResizeObserver(layout);
    resize.observe(canvas);
    layout();
    canvas.addEventListener("click", onClick);
    canvas.addEventListener("mousemove", onMove);
    document.addEventListener("visibilitychange", onVisibility);
    if (reduce) {
      Object.assign(cam, goal);
      draw();
    } else start();
    return () => {
      cancelAnimationFrame(raf);
      resize.disconnect();
      theme.disconnect();
      canvas.removeEventListener("click", onClick);
      canvas.removeEventListener("mousemove", onMove);
      document.removeEventListener("visibilitychange", onVisibility);
      select.current = () => {};
    };
  }, []);

  useEffect(() => {
    select.current(selected);
  }, [selected, stations]);

  const idPrefix = useId();
  const has = new Set(stations.map((s) => s.region));
  const hasRestricted = OPENABLE_REGIONS.some((r) => has.has(r) && !openRegions.includes(r));
  const dot = (region: string | null) =>
    region === null
      ? "border-2 border-slate-900"
      : !has.has(region)
        ? "bg-slate-300"
        : openRegions.includes(region)
          ? "bg-accent"
          : "bg-accent2";
  const statusId = (region: string | null) =>
    region === null
      ? undefined
      : !has.has(region)
        ? `${idPrefix}-none`
        : openRegions.includes(region)
          ? `${idPrefix}-open`
          : `${idPrefix}-restricted`;
  const chips: [string | null, string, number][] = [
    [null, t("login.map.world"), models.length],
    ...OPENABLE_REGIONS.map((r): [string, string, number] => [r, t(regionLabelKey(r)), counts[r]]),
  ];
  return (
    <div className="relative h-[26rem] overflow-hidden rounded-lg border border-slate-200 bg-slate-50" data-login-map="">
      <canvas
        ref={canvasRef}
        role="img"
        aria-label={t("login.map.label")}
        className="absolute inset-0 block h-full w-full"
      />
      <div className="absolute left-3 top-2.5 flex max-w-[calc(100%-1.5rem)] flex-wrap gap-1.5" role="group" aria-label={t("login.map.continents")}>
        {chips.map(([region, name, n]) => {
          const pressed = selected === region;
          return (
            <button
              key={region ?? "world"}
              type="button"
              aria-pressed={pressed}
              aria-describedby={statusId(region)}
              onClick={() => onSelect(region === null || pressed ? null : region)}
              className={`inline-flex min-h-9 items-center gap-1.5 rounded-full px-3 text-[13px] text-slate-900 ${
                pressed ? "border-2 border-slate-900 bg-slate-100" : "border border-slate-200 bg-slate-50/90"
              }`}
            >
              <span aria-hidden="true" className={`box-border h-2.5 w-2.5 rounded-full ${dot(region)}`} />
              <span className="font-semibold">{name}</span>
              <span className="tabular-nums opacity-75">{n}</span>
            </button>
          );
        })}
      </div>
      <div className="absolute bottom-2.5 right-3 flex flex-wrap gap-x-3 gap-y-1 rounded-md bg-slate-50/90 px-2.5 py-1.5 text-xs text-slate-700">
        <span id={`${idPrefix}-open`} className="flex items-center gap-1.5">
          <span aria-hidden="true" className="h-2.5 w-2.5 rounded-full bg-accent" />
          {t("login.map.open")}
        </span>
        {hasRestricted && (
          <span id={`${idPrefix}-restricted`} className="flex items-center gap-1.5">
            <span aria-hidden="true" className="h-2.5 w-2.5 rounded-full bg-accent2" />
            {t("login.map.restricted")}
          </span>
        )}
        <span id={`${idPrefix}-none`} className="flex items-center gap-1.5">
          <span aria-hidden="true" className="h-2.5 w-2.5 rounded-full bg-slate-300" />
          {t("login.map.none")}
        </span>
      </div>
    </div>
  );
}
