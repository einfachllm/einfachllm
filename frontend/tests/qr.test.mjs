import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { qrMatrix } from "../src/lib/qr.ts";

// Reference matrices generated with the `qrcode` python package (byte mode,
// one segment, border 0) and validated against it. Each key is
// "<case>@<ecl>|m<mask>"; rows are "0"/"1" strings, row-major, no quiet zone.
// The case set covers every corrected ISO table cell (see qr.ts): bigM lands
// on v9-M, q80/q130/otpauthQ on v7/v8/v9-Q, urlH/h62/h70/otpauthH on
// v6/v7/v8/v9-H, plus the v7+ version-info path (otpauthQ/H, bigM, q130).
const fixtures = JSON.parse(
  readFileSync(new URL("./qr-fixtures.json", import.meta.url), "utf8"),
);

const otpauth =
  "otpauth://totp/einfachllm%3Amaster?secret=6J3KEXT33P2AJQH4KX67XK5HYP60SU32&issuer=einfachllm";
const CASES = {
  A: { text: "A", ecl: "M", version: 1 },
  otpauth: { text: otpauth, ecl: "M", version: 6 },
  utf8: { text: "Grüße → ✅ müde", ecl: "M", version: 2 },
  v8boundary: { text: "x".repeat(134), ecl: "M", version: 8 },
  bigM: { text: "m".repeat(160), ecl: "M", version: 9 },
  q80: { text: "q".repeat(80), ecl: "Q", version: 7 },
  otpauthQ: { text: otpauth, ecl: "Q", version: 8 },
  q130: { text: "q".repeat(130), ecl: "Q", version: 9 },
  urlH: {
    text: "https://example.com/login?state=abcdefghijklmnopqrst",
    ecl: "H",
    version: 6,
  },
  h62: { text: "h".repeat(62), ecl: "H", version: 7 },
  h70: { text: "h".repeat(70), ecl: "H", version: 8 },
  otpauthH: { text: otpauth, ecl: "H", version: 9 },
};

test("forced masks match the reference byte for byte", () => {
  for (const [key, rows] of Object.entries(fixtures)) {
    const [caseEcl, m] = key.split("|");
    const at = caseEcl.indexOf("@");
    const name = caseEcl.slice(0, at);
    const ecl = caseEcl.slice(at + 1);
    const mask = Number(m.slice(1));
    const got = qrMatrix(CASES[name].text, { ecl, mask });
    assert.deepEqual(
      got.map((row) => row.map((b) => (b ? "1" : "0")).join("")),
      rows,
      `${key}: matrix mismatch`,
    );
  }
});

test("minimal version matches the ISO capacity for every case", () => {
  for (const [name, { text, ecl, version }] of Object.entries(CASES)) {
    const size = qrMatrix(text, { ecl, mask: 0 }).length;
    assert.equal((size - 17) / 4, version, `${name}: wrong version`);
  }
});

test("auto mask picks the same matrix as the reference penalty", () => {
  // python qrcode's best-mask choice for these cases: A→4, otpauth→2, utf8→5, v8→2.
  // (python's penalty deviates from ISO on some level/version combos; these four agree.)
  const best = { A: 4, otpauth: 2, utf8: 5, v8boundary: 2 };
  for (const [name, mask] of Object.entries(best)) {
    const auto = qrMatrix(CASES[name].text, { ecl: "M" });
    const forced = qrMatrix(CASES[name].text, { ecl: "M", mask });
    assert.deepEqual(auto, forced, `${name}: auto mask diverges from the reference choice`);
  }
});

test("version selection errors beyond supported range", () => {
  assert.throws(() => qrMatrix("y".repeat(300), { mask: 0 }), /QR data too long/);
});
