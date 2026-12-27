// Spread the demo traffic over the last 48 hours (run.sh, gateway stopped).
//
// run.sh sends every demo request within a minute, so the usage trend would be
// a single point. This moves each usage row to a random time in one of the
// previous 47 hours, weighted towards a working day (CET) and with the older
// day at 80 % of the newer one (so the dashboard's "vs previous" deltas show
// modest growth instead of "new"), and moves the
// hourly rollup's watermark before the oldest row so the aggregator rolls the
// moved hours up on the next start instead of reading an empty rollup.
// Costs, tokens and budget spend are untouched: they are the gateway's own.
//
// usage: node backdate.mjs <sqlite file>
import { DatabaseSync } from "node:sqlite";

const db = new DatabaseSync(process.argv[2]);
const rows = db.prepare("SELECT id, ts FROM usage_logs ORDER BY id").all();
if (rows.length === 0) throw new Error("no usage rows to spread");

const parse = (ts) => new Date(ts.replace(" ", "T") + "Z");
const fmt = (d) => d.toISOString().replace("T", " ").replace("Z", "").padEnd(26, "0");
const hourOf = (d) => new Date(Math.floor(d.getTime() / 3_600_000) * 3_600_000);

const newest = rows.map((r) => parse(r.ts)).reduce((a, b) => (a > b ? a : b));
const hours = Array.from({ length: 47 }, (_, i) => hourOf(new Date(newest.getTime() - (i + 1) * 3_600_000)));
const older = (h) => newest.getTime() - h.getTime() > 24 * 3_600_000;
const weight = (h) => {
  const cet = (h.getUTCHours() + 1) % 24;
  const day = older(h) ? 0.8 : 1;
  if (cet < 7 || cet >= 20) return 0.15 * day;
  return ((cet >= 9 && cet < 12) || (cet >= 13 && cet < 17) ? 1 : 0.55) * day;
};
const total = hours.reduce((sum, h) => sum + weight(h), 0);
const pick = () => {
  let r = Math.random() * total;
  for (const h of hours) if ((r -= weight(h)) <= 0) return h;
  return hours[hours.length - 1];
};

const update = db.prepare("UPDATE usage_logs SET ts = ? WHERE id = ?");
db.exec("BEGIN");
// In id order, as a gateway writes them: the request log lists by id.
const times = rows.map(() => pick().getTime() + Math.floor(Math.random() * 3_600_000)).sort((a, b) => a - b);
rows.forEach(({ id }, i) => update.run(fmt(new Date(times[i])), id));
const oldest = hours[hours.length - 1];
const watermark = fmt(new Date(oldest.getTime() - 3_600_000)).slice(0, 13) + ":00";
db.prepare("UPDATE rollup_watermarks SET watermark = ? WHERE name = 'usage_hourly'").run(watermark);
db.exec("COMMIT");
console.log(`spread ${rows.length} rows over 47 hours; rollup watermark ${watermark}`);
