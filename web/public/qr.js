// Compact, zero-dependency ISO/IEC 18004 QR Code SVG Generator (Byte mode, EC Level L, Versions 1..10).
(function (global) {
  "use strict";

  // Total codewords & EC codewords per block for EC Level L (Versions 1..10)
  const V_SPECS = [
    null,
    { total: 26, ecPerBlock: 7, blocks1: 1, data1: 19, blocks2: 0, data2: 0, align: [] },
    { total: 44, ecPerBlock: 10, blocks1: 1, data1: 34, blocks2: 0, data2: 0, align: [6, 18] },
    { total: 70, ecPerBlock: 15, blocks1: 1, data1: 55, blocks2: 0, data2: 0, align: [6, 22] },
    { total: 100, ecPerBlock: 20, blocks1: 1, data1: 80, blocks2: 0, data2: 0, align: [6, 26] },
    { total: 134, ecPerBlock: 26, blocks1: 1, data1: 108, blocks2: 0, data2: 0, align: [6, 30] },
    { total: 172, ecPerBlock: 18, blocks1: 2, data1: 68, blocks2: 0, data2: 0, align: [6, 34] },
    { total: 196, ecPerBlock: 20, blocks1: 2, data1: 78, blocks2: 0, data2: 0, align: [6, 22, 38] },
    { total: 242, ecPerBlock: 24, blocks1: 2, data1: 97, blocks2: 0, data2: 0, align: [6, 24, 42] },
    { total: 292, ecPerBlock: 30, blocks1: 2, data1: 116, blocks2: 0, data2: 0, align: [6, 26, 46] },
    { total: 346, ecPerBlock: 18, blocks1: 2, data1: 68, blocks2: 2, data2: 69, align: [6, 28, 50] }
  ];

  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const root = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], root);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const rem = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      rem.copyWithin(0, 1);
      rem[ecLen - 1] = 0;
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return rem;
  }

  function encodeQRMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    let ver = 1;
    while (ver <= 10) {
      const s = V_SPECS[ver];
      const capBytes = s.blocks1 * s.data1 + s.blocks2 * s.data2 - (ver <= 9 ? 2 : 3);
      if (bytes.length <= capBytes) break;
      ver++;
    }
    if (ver > 10) return null;

    const spec = V_SPECS[ver];
    const totalData = spec.blocks1 * spec.data1 + spec.blocks2 * spec.data2;
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };

    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, ver <= 9 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);
    const maxBits = totalData * 8;
    pushBits(0, Math.min(4, maxBits - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);

    const dataCodewords = new Uint8Array(totalData);
    for (let i = 0; i < bits.length / 8; i++) {
      let v = 0;
      for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
      dataCodewords[i] = v;
    }
    const padBytes = [0xec, 0x11];
    for (let i = bits.length / 8, p = 0; i < totalData; i++, p ^= 1) {
      dataCodewords[i] = padBytes[p];
    }

    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < spec.blocks1; i++) {
      const blk = dataCodewords.slice(offset, offset + spec.data1);
      offset += spec.data1;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, spec.ecPerBlock));
    }
    for (let i = 0; i < spec.blocks2; i++) {
      const blk = dataCodewords.slice(offset, offset + spec.data2);
      offset += spec.data2;
      dataBlocks.push(blk);
      ecBlocks.push(rsEncode(blk, spec.ecPerBlock));
    }

    const finalCodewords = [];
    const maxBlockLen = Math.max(spec.data1, spec.data2);
    for (let i = 0; i < maxBlockLen; i++) {
      for (const blk of dataBlocks) if (i < blk.length) finalCodewords.push(blk[i]);
    }
    for (let i = 0; i < spec.ecPerBlock; i++) {
      for (const blk of ecBlocks) finalCodewords.push(blk[i]);
    }

    const size = ver * 4 + 17;
    const mod = Array.from({ length: size }, () => new Array(size).fill(false));
    const isFunc = Array.from({ length: size }, () => new Array(size).fill(false));

    const setFunc = (r, c, dark) => {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        mod[r][c] = dark;
        isFunc[r][c] = true;
      }
    };

    const drawFinder = (r, c) => {
      for (let dy = -1; dy <= 7; dy++) {
        for (let dx = -1; dx <= 7; dx++) {
          const xx = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
          setFunc(r + dy, c + dx, xx !== 2 && xx !== 4);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    for (let i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }

    const aPos = spec.align;
    for (let i = 0; i < aPos.length; i++) {
      for (let j = 0; j < aPos.length; j++) {
        if ((i === 0 && j === 0) || (i === 0 && j === aPos.length - 1) || (i === aPos.length - 1 && j === 0)) continue;
        const cr = aPos[i], cc = aPos[j];
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            setFunc(cr + dy, cc + dx, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
          }
        }
      }
    }

    // Reserve format areas + dark module
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        isFunc[8][i] = true;
        isFunc[i][8] = true;
      }
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8][size - 1 - i] = true;
      isFunc[size - 1 - i][8] = true;
    }
    setFunc(size - 8, 8, true);

    // Place data bits (mask 0: (r + c) % 2 === 0)
    let bitIdx = 0;
    const totalBits = finalCodewords.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          const upward = ((right + 1) & 2) === 0;
          const r = upward ? size - 1 - vert : vert;
          if (!isFunc[r][c]) {
            let dark = false;
            if (bitIdx < totalBits) {
              dark = ((finalCodewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
              bitIdx++;
            }
            if ((r + c) % 2 === 0) dark = !dark;
            mod[r][c] = dark;
          }
        }
      }
    }

    // Format bits for EC Level L (01) + Mask 0 (000) => precomputed BCH = 0x77c4
    const fmtBits = 0x77c4;
    for (let i = 0; i <= 5; i++) setFunc(8, i, ((fmtBits >>> i) & 1) === 1);
    setFunc(8, 7, ((fmtBits >>> 6) & 1) === 1);
    setFunc(8, 8, ((fmtBits >>> 7) & 1) === 1);
    setFunc(7, 8, ((fmtBits >>> 8) & 1) === 1);
    for (let i = 9; i < 15; i++) setFunc(14 - i, 8, ((fmtBits >>> i) & 1) === 1);

    for (let i = 0; i < 8; i++) setFunc(8, size - 1 - i, ((fmtBits >>> i) & 1) === 1);
    for (let i = 8; i < 15; i++) setFunc(size - 15 + i, 8, ((fmtBits >>> i) & 1) === 1);

    return mod;
  }

  function renderQRSVG(text, pxSize) {
    const mat = encodeQRMatrix(text);
    if (!mat) return `<div class="qr-fallback">URL too long for compact QR</div>`;
    const n = mat.length;
    const margin = 3;
    const total = n + margin * 2;
    let path = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (mat[r][c]) {
          path += `M${c + margin},${r + margin}h1v1h-1z`;
        }
      }
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${pxSize || 200}" height="${pxSize || 200}" shape-rendering="crispEdges">
      <rect width="100%" height="100%" fill="#ffffff" rx="2"/>
      <path d="${path}" fill="#0f172a"/>
    </svg>`;
  }

  global.LanRoomQR = { renderQRSVG };
})(typeof window !== "undefined" ? window : globalThis);
