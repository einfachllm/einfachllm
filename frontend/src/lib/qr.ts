// Minimal QR code encoder: byte mode (UTF-8), error-correction levels L/M/Q/H,
// versions 1-10 (up to 271 bytes at L). Covers the otpauth URIs used for TOTP
// enrolment (~100 bytes, version 6 at M) with headroom. Returns the module
// matrix (dark = true), row-major, without quiet zone; the caller adds margin.

export type QrEcl = "L" | "M" | "Q" | "H";

// Reed-Solomon codewords per block and number of blocks, versions 1-10 (ISO/IEC 18004).
const ECC_PER_BLOCK: Record<QrEcl, number[]> = {
  L: [7, 10, 15, 20, 26, 18, 20, 24, 30, 18],
  M: [10, 16, 26, 18, 24, 16, 18, 22, 22, 26],
  Q: [13, 22, 18, 26, 18, 24, 18, 22, 20, 24],
  H: [17, 28, 22, 16, 22, 28, 26, 26, 24, 28],
};
const ECC_BLOCKS: Record<QrEcl, number[]> = {
  L: [1, 1, 1, 1, 1, 2, 2, 2, 2, 4],
  M: [1, 1, 1, 2, 2, 4, 4, 4, 5, 5],
  Q: [1, 1, 2, 2, 4, 4, 6, 6, 8, 8],
  H: [1, 1, 2, 4, 4, 4, 5, 6, 8, 8],
};
// Two-bit field in the format information.
const ECL_FORMAT_BITS: Record<QrEcl, number> = { L: 1, M: 0, Q: 3, H: 2 };

function numRawDataModules(ver: number): number {
  let result = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const numAlign = Math.floor(ver / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (ver >= 7) result -= 36;
  }
  return result;
}

function numDataCodewords(ver: number, ecl: QrEcl): number {
  return (
    Math.floor(numRawDataModules(ver) / 8) -
    ECC_PER_BLOCK[ecl][ver - 1] * ECC_BLOCKS[ecl][ver - 1]
  );
}

// Alignment pattern center coordinates (always including the 6 near each finder).
function alignmentPositions(ver: number): number[] {
  if (ver === 1) return [];
  const numAlign = Math.floor(ver / 7) + 2;
  const step = Math.ceil((ver * 4 + 4) / (numAlign * 2 - 2)) * 2;
  const result = [6];
  for (let pos = ver * 4 + 10; result.length < numAlign; pos -= step)
    result.splice(1, 0, pos);
  return result;
}

// Galois field GF(256) with primitive polynomial 0x11D (QR uses α = 2).
function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function rsDivisor(degree: number): number[] {
  const result = new Array(degree).fill(0);
  result.push(1); // monomial x^degree
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < result.length; j++) {
      result[j] = gfMul(result[j], root);
      if (j + 1 < result.length) result[j] ^= result[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return result;
}

function rsRemainder(data: number[], divisor: number[]): number[] {
  // Synthetic division: register holds the partial remainder (degree < ecc count).
  // The divisor's leading x^degree term is implicit and never XORed back in.
  const result = new Array(divisor.length - 1).fill(0);
  for (const b of data) {
    const factor = b ^ (result.shift() as number);
    result.push(0);
    for (let i = 0; i < divisor.length - 1; i++)
      result[i] ^= gfMul(divisor[i + 1], factor);
  }
  return result;
}

// Encode UTF-8 bytes: mode 0100, byte count (8 bits for v1-9, 16 for v10),
// terminator, pad codewords 0xEC/0x11 alternating.
function encodeCodewords(bytes: Uint8Array, ver: number, ecl: QrEcl): number[] {
  const capacityBits = numDataCodewords(ver, ecl) * 8;
  const bits: number[] = [];
  const push = (value: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) push(b, 8);
  push(0, Math.min(4, capacityBits - bits.length));
  if (bits.length % 8 !== 0) push(0, 8 - (bits.length % 8));
  for (let pad = 0xec; bits.length < capacityBits; pad ^= 0xec ^ 0x11) push(pad, 8);
  const codewords: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    codewords.push(b);
  }
  return codewords;
}

// Split data into blocks, append each block's Reed-Solomon ECC, interleave
// (data byte p of every block, then ECC byte p of every block).
function addEccAndInterleave(data: number[], ver: number, ecl: QrEcl): number[] {
  const numBlocks = ECC_BLOCKS[ecl][ver - 1];
  const blockEccLen = ECC_PER_BLOCK[ecl][ver - 1];
  const rawCodewords = Math.floor(numRawDataModules(ver) / 8);
  const numShortBlocks = numBlocks - (rawCodewords % numBlocks);
  const shortBlockDataLen = Math.floor(rawCodewords / numBlocks) - blockEccLen;
  const divisor = rsDivisor(blockEccLen);
  const blocks: { data: number[]; ecc: number[] }[] = [];
  let k = 0;
  for (let i = 0; i < numBlocks; i++) {
    const dataLen = shortBlockDataLen + (i < numShortBlocks ? 0 : 1);
    const blockData = data.slice(k, k + dataLen);
    k += dataLen;
    blocks.push({ data: blockData, ecc: rsRemainder(blockData, divisor) });
  }
  const result: number[] = [];
  for (let p = 0; p <= shortBlockDataLen; p++)
    for (let i = 0; i < numBlocks; i++)
      if (p < blocks[i].data.length) result.push(blocks[i].data[p]);
  for (let p = 0; p < blockEccLen; p++)
    for (let i = 0; i < numBlocks; i++) result.push(blocks[i].ecc[p]);
  return result;
}

function maskBit(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0:
      return (y + x) % 2 === 0;
    case 1:
      return y % 2 === 0;
    case 2:
      return x % 3 === 0;
    case 3:
      return (x + y) % 3 === 0;
    case 4:
      return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5:
      return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6:
      return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    default:
      return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
  }
}

type Matrix = { modules: boolean[][]; isFunction: boolean[][]; size: number };

function drawFunctionPatterns(m: Matrix, ver: number, ecl: QrEcl, mask: number): void {
  const { size } = m;
  const set = (x: number, y: number, dark: boolean) => {
    m.modules[y][x] = dark;
    m.isFunction[y][x] = true;
  };
  // Finder patterns (7x7 with separators).
  const finder = (cx: number, cy: number) => {
    for (let dy = -4; dy <= 4; dy++)
      for (let dx = -4; dx <= 4; dx++) {
        const x = cx + dx;
        const y = cy + dy;
        if (x >= 0 && x < size && y >= 0 && y < size) {
          const dist = Math.max(Math.abs(dx), Math.abs(dy));
          set(x, y, dist !== 2 && dist !== 4);
        }
      }
  };
  finder(3, 3);
  finder(size - 4, 3);
  finder(3, size - 4);
  // Timing patterns.
  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0;
    if (!m.isFunction[6][i]) set(i, 6, dark);
    if (!m.isFunction[i][6]) set(6, i, dark);
  }
  // Alignment patterns, skipping the three finder corners.
  const pos = alignmentPositions(ver);
  for (let i = 0; i < pos.length; i++)
    for (let j = 0; j < pos.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === pos.length - 1) || (i === pos.length - 1 && j === 0))
        continue;
      const cx = pos[i];
      const cy = pos[j];
      for (let dy = -2; dy <= 2; dy++)
        for (let dx = -2; dx <= 2; dx++)
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  // Format information (two copies, 15 bits, BCH-masked).
  const fmtData = ECL_FORMAT_BITS[ecl] << 3 | mask;
  let rem = fmtData;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const fmtBits = ((fmtData << 10) | rem) ^ 0x5412;
  const bit = (v: number, i: number) => ((v >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) set(8, i, bit(fmtBits, i));
  set(8, 7, bit(fmtBits, 6));
  set(8, 8, bit(fmtBits, 7));
  set(7, 8, bit(fmtBits, 8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, bit(fmtBits, i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(fmtBits, i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(fmtBits, i));
  set(6, 8, true); // always-dark format module
  set(8, size - 8, true); // dark module
  // Version information (v7+), two 3x6 copies, 18-bit BCH.
  if (ver >= 7) {
    let vrem = ver;
    for (let i = 0; i < 12; i++) vrem = (vrem << 1) ^ ((vrem >>> 11) * 0x1f25);
    const verBits = (ver << 12) | vrem;
    for (let i = 0; i < 18; i++) {
      const b = bit(verBits, i);
      const a = size - 11 + (i % 3);
      const c = Math.floor(i / 3);
      set(a, c, b);
      set(c, a, b);
    }
  }
}

function drawCodewords(m: Matrix, codewords: number[]): void {
  const { size } = m;
  let i = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++)
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!m.isFunction[y][x] && i < totalBits) {
          m.modules[y][x] = ((codewords[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
          i++;
        }
      }
  }
}

function applyMask(m: Matrix, mask: number): void {
  for (let y = 0; y < m.size; y++)
    for (let x = 0; x < m.size; x++)
      if (!m.isFunction[y][x] && maskBit(mask, x, y)) m.modules[y][x] = !m.modules[y][x];
}

// Penalty score for choosing a mask (ISO/IEC 18004 rules N1-N4).
function penaltyScore(modules: boolean[][]): number {
  const size = modules.length;
  let score = 0;
  // N1: five or more same-color modules in a row/column.
  for (let axis = 0; axis < 2; axis++)
    for (let a = 0; a < size; a++) {
      let runColor = axis === 0 ? modules[a][0] : modules[0][a];
      let runLen = 1;
      for (let b = 1; b < size; b++) {
        const c = axis === 0 ? modules[a][b] : modules[b][a];
        if (c === runColor) {
          runLen++;
          if (runLen === 5) score += 3;
          else if (runLen > 5) score++;
        } else {
          runColor = c;
          runLen = 1;
        }
      }
    }
  // N2: every 2x2 block of one color.
  for (let y = 0; y < size - 1; y++)
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y][x];
      if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1])
        score += 3;
    }
  // N3: finder-like 1011101 with four light modules on one side (edges count
  // as light via the quiet-zone padding).
  const pad = [0, 0, 0, 0];
  const line = (get: (i: number) => boolean): number[] => [
    ...pad,
    ...Array.from({ length: size }, (_, i) => (get(i) ? 1 : 0)),
    ...pad,
  ];
  const patterns = [
    [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1],
  ];
  const lines: number[][] = [];
  for (let y = 0; y < size; y++) lines.push(line((i) => modules[y][i]));
  for (let x = 0; x < size; x++) lines.push(line((i) => modules[i][x]));
  for (const l of lines)
    for (let start = 0; start + 11 <= l.length; start++) {
      for (const p of patterns) {
        let ok = true;
        for (let i = 0; i < 11 && ok; i++) if (l[start + i] !== p[i]) ok = false;
        if (ok) {
          score += 40;
          break;
        }
      }
    }
  // N4: deviation of the dark-module share from 50%.
  let dark = 0;
  for (const row of modules) for (const c of row) if (c) dark++;
  const total = size * size;
  const k = Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1;
  score += k * 10;
  return score;
}

function build(ver: number, ecl: QrEcl, codewords: number[], mask: number): boolean[][] {
  const size = ver * 4 + 17;
  const m: Matrix = {
    size,
    modules: Array.from({ length: size }, () => new Array<boolean>(size).fill(false)),
    isFunction: Array.from({ length: size }, () => new Array<boolean>(size).fill(false)),
  };
  drawFunctionPatterns(m, ver, ecl, mask);
  drawCodewords(m, codewords);
  applyMask(m, mask);
  return m.modules;
}

export function qrMatrix(text: string, opts?: { ecl?: QrEcl; mask?: number }): boolean[][] {
  const ecl = opts?.ecl ?? "M";
  const bytes = new TextEncoder().encode(text);
  let ver = 0;
  for (let v = 1; v <= 10; v++) {
    const countBits = v < 10 ? 8 : 16;
    if (numDataCodewords(v, ecl) * 8 >= 4 + countBits + bytes.length * 8) {
      ver = v;
      break;
    }
  }
  if (ver === 0) throw new Error("QR data too long (versions 1-10 supported)");
  const codewords = addEccAndInterleave([...encodeCodewords(bytes, ver, ecl)], ver, ecl);
  const forced = opts?.mask;
  if (forced !== undefined) {
    if (forced < 0 || forced > 7) throw new Error("mask must be 0-7");
    return build(ver, ecl, codewords, forced);
  }
  let best: boolean[][] | null = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const modules = build(ver, ecl, codewords, mask);
    const score = penaltyScore(modules);
    if (score < bestScore) {
      bestScore = score;
      best = modules;
    }
  }
  return best as boolean[][];
}
