// Pure-JS Zero-CA Security Suite for LanRoom PWA:
// - SHA-256 & HMAC-SHA256
// - PBKDF2-HMAC-SHA256 (client-side AuthToken & RoomMasterKey derivation)
// - RFC 7748 X25519 ECDH (encrypted login & reconnect handshakes over plain HTTP)
// - RFC 8439 ChaCha20-Poly1305 AEAD (end-to-end encryption for text, metadata & 4MB file chunks)
// - Streaming BLAKE3 (256-bit)
// Works identically in HTTPS AND plain LAN HTTP (http://192.168.x.x) where window.crypto.subtle is undefined!
(function (global) {
  "use strict";

  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function rotl(x, n) {
    return (x << n) | (x >>> (32 - n));
  }

  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  function utf8Decode(bytes) {
    return new TextDecoder().decode(bytes);
  }

  function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function hexToBytes(hex) {
    const clean = String(hex || "").trim();
    if (clean.length % 2 !== 0) throw new Error("Invalid hex string");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.substr(i * 2, 2), 16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    if (typeof Buffer !== "undefined") {
      return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
    }
    let bin = "";
    const step = 0x8000;
    for (let i = 0; i < bytes.length; i += step) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    if (typeof Buffer !== "undefined") {
      return new Uint8Array(Buffer.from(b64, "base64"));
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    if (typeof crypto !== "undefined" && crypto.getRandomValues) {
      // Note: crypto.getRandomValues IS available even in non-HTTPS contexts in all browsers!
      crypto.getRandomValues(out);
      return out;
    }
    if (typeof require === "function") {
      const nodeCrypto = require("crypto");
      return new Uint8Array(nodeCrypto.randomBytes(n));
    }
    throw new Error("Secure CSPRNG unavailable");
  }

  // ---------------- SHA-256, HMAC-SHA256 & Fast PBKDF2-SHA256 ----------------
  const SHA256_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);

  const _shaW = new Uint32Array(64);

  function sha256CompressBlock(state, dv, offset) {
    for (let i = 0; i < 16; i++) {
      _shaW[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = _shaW[i - 15];
      const w2 = _shaW[i - 2];
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      _shaW[i] = (_shaW[i - 16] + s0 + _shaW[i - 7] + s1) >>> 0;
    }

    let a = state[0], b = state[1], c = state[2], d = state[3];
    let e = state[4], f = state[5], g = state[6], h = state[7];

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + _shaW[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e;
      e = (d + temp1) >>> 0;
      d = c; c = b; b = a;
      a = (temp1 + temp2) >>> 0;
    }

    state[0] = (state[0] + a) >>> 0; state[1] = (state[1] + b) >>> 0;
    state[2] = (state[2] + c) >>> 0; state[3] = (state[3] + d) >>> 0;
    state[4] = (state[4] + e) >>> 0; state[5] = (state[5] + f) >>> 0;
    state[6] = (state[6] + g) >>> 0; state[7] = (state[7] + h) >>> 0;
  }

  function sha256Bytes(msgBytes) {
    const state = new Uint32Array(SHA256_IV);
    const bitLenHi = Math.floor((msgBytes.length * 8) / 4294967296) >>> 0;
    const bitLenLo = (msgBytes.length * 8) >>> 0;
    const padLen = ((msgBytes.length + 9 + 63) & ~63);
    const padded = new Uint8Array(padLen);
    padded.set(msgBytes);
    padded[msgBytes.length] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(padLen - 8, bitLenHi, false);
    dv.setUint32(padLen - 4, bitLenLo, false);

    for (let off = 0; off < padLen; off += 64) {
      sha256CompressBlock(state, dv, off);
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, state[i], false);
    return out;
  }

  function hmacSha256Bytes(msgBytes, keyBytesInput) {
    let keyBytes = keyBytesInput;
    if (keyBytes.length > 64) keyBytes = sha256Bytes(keyBytes);
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      const kb = i < keyBytes.length ? keyBytes[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    const inner = new Uint8Array(64 + msgBytes.length);
    inner.set(ipad, 0);
    inner.set(msgBytes, 64);
    const innerHash = sha256Bytes(inner);

    const outer = new Uint8Array(64 + 32);
    outer.set(opad, 0);
    outer.set(innerHash, 64);
    return sha256Bytes(outer);
  }

  function hmacSha256Hex(challengeStr, secretStr) {
    return bytesToHex(hmacSha256Bytes(utf8Bytes(challengeStr), utf8Bytes(secretStr)));
  }

  // Optimized PBKDF2-HMAC-SHA256 (32-byte output) using precomputed HMAC ipad/opad midstates
  function pbkdf2Sha256(passwordStr, saltStr, iterations) {
    let keyBytes = utf8Bytes(passwordStr);
    const saltBytes = utf8Bytes(saltStr);
    if (keyBytes.length > 64) keyBytes = sha256Bytes(keyBytes);

    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      const kb = i < keyBytes.length ? keyBytes[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }

    const istate = new Uint32Array(SHA256_IV);
    sha256CompressBlock(istate, new DataView(ipad.buffer), 0);
    const ostate = new Uint32Array(SHA256_IV);
    sha256CompressBlock(ostate, new DataView(opad.buffer), 0);

    // U_1 = HMAC(P, Salt || INT_32_BE(1))
    const saltBlock = new Uint8Array(saltBytes.length + 4);
    saltBlock.set(saltBytes, 0);
    new DataView(saltBlock.buffer).setUint32(saltBytes.length, 1, false);
    let u = hmacSha256Bytes(saltBlock, keyBytes);

    const dk = new Uint32Array(8);
    const udv = new DataView(u.buffer);
    for (let i = 0; i < 8; i++) dk[i] = udv.getUint32(i * 4, false);

    // Preallocated 64-byte single-block buffer for 32-byte U_i + padding (total len = 64+32 = 96 bytes = 768 bits)
    const blk = new Uint8Array(64);
    const bdv = new DataView(blk.buffer);
    const work = new Uint32Array(8);
    const uWords = new Uint32Array(8);
    for (let i = 0; i < 8; i++) uWords[i] = dk[i];

    for (let iter = 1; iter < iterations; iter++) {
      blk.fill(0);
      for (let j = 0; j < 8; j++) bdv.setUint32(j * 4, uWords[j], false);
      blk[32] = 0x80;
      bdv.setUint32(60, 768, false); // (64 + 32) * 8 bits

      work.set(istate);
      sha256CompressBlock(work, bdv, 0);

      for (let j = 0; j < 8; j++) bdv.setUint32(j * 4, work[j], false);
      work.set(ostate);
      sha256CompressBlock(work, bdv, 0);

      for (let j = 0; j < 8; j++) {
        uWords[j] = work[j];
        dk[j] = (dk[j] ^ work[j]) >>> 0;
      }
    }

    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, dk[i], false);
    return out;
  }

  function deriveAuthToken(roomID, password) {
    return bytesToHex(pbkdf2Sha256(password, "lanroom-auth:" + roomID, 100000));
  }

  function deriveRoomMasterKey(password, e2eeSalt) {
    return pbkdf2Sha256(password, "lanroom-e2ee:" + e2eeSalt, 100000);
  }

  // ---------------- RFC 7748 X25519 ECDH ----------------
  const P25519 = (1n << 255n) - 19n;
  const A24 = 121665n;

  function modP(x) {
    const r = x % P25519;
    return r < 0n ? r + P25519 : r;
  }

  function modPow25519(base, exp) {
    let res = 1n;
    let b = modP(base);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % P25519;
      b = (b * b) % P25519;
      e >>= 1n;
    }
    return res;
  }

  function x25519ScalarMult(scalarBytes32, uBytes32) {
    const k = new Uint8Array(scalarBytes32);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    const uArr = new Uint8Array(uBytes32);
    uArr[31] &= 127;

    let scalar = 0n;
    let u = 0n;
    for (let i = 31; i >= 0; i--) {
      scalar = (scalar << 8n) | BigInt(k[i]);
      u = (u << 8n) | BigInt(uArr[i]);
    }
    u = modP(u);

    let x_1 = u;
    let x_2 = 1n, z_2 = 0n;
    let x_3 = u, z_3 = 1n;
    let swap = 0n;

    for (let t = 254n; t >= 0n; t--) {
      const k_t = (scalar >> t) & 1n;
      swap ^= k_t;
      if (swap === 1n) {
        let tmp = x_2; x_2 = x_3; x_3 = tmp;
        tmp = z_2; z_2 = z_3; z_3 = tmp;
      }
      swap = k_t;

      const A = modP(x_2 + z_2);
      const AA = modP(A * A);
      const B = modP(x_2 - z_2);
      const BB = modP(B * B);
      const E = modP(AA - BB);
      const C = modP(x_3 + z_3);
      const D = modP(x_3 - z_3);
      const DA = modP(D * A);
      const CB = modP(C * B);

      const sum = modP(DA + CB);
      x_3 = modP(sum * sum);
      const diff = modP(DA - CB);
      z_3 = modP(x_1 * modP(diff * diff));
      x_2 = modP(AA * BB);
      z_2 = modP(E * modP(AA + modP(A24 * E)));
    }

    if (swap === 1n) {
      let tmp = x_2; x_2 = x_3; x_3 = tmp;
      tmp = z_2; z_2 = z_3; z_3 = tmp;
    }

    const res = modP(x_2 * modPow25519(z_2, P25519 - 2n));
    const out = new Uint8Array(32);
    let v = res;
    for (let i = 0; i < 32; i++) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

  function x25519GenerateKeypair() {
    const priv = randomBytes(32);
    const basePoint = new Uint8Array(32);
    basePoint[0] = 9;
    const pub = x25519ScalarMult(priv, basePoint);
    return { privateKey: priv, publicKey: pub };
  }

  function deriveEnvelopeKey(clientPubBytes, serverPubBytes, sharedBytes) {
    const prefix = utf8Bytes("lanroom-x25519-env-v1:");
    const buf = new Uint8Array(prefix.length + 32 + 32 + 32);
    buf.set(prefix, 0);
    buf.set(clientPubBytes, prefix.length);
    buf.set(serverPubBytes, prefix.length + 32);
    buf.set(sharedBytes, prefix.length + 64);
    return sha256Bytes(buf);
  }

  function createEphemeralEnvelopeChannel(serverPubHex) {
    const serverPub = hexToBytes(serverPubHex);
    const kp = x25519GenerateKeypair();
    const shared = x25519ScalarMult(kp.privateKey, serverPub);
    const envKey = deriveEnvelopeKey(kp.publicKey, serverPub, shared);
    return {
      clientPublicKeyHex: bytesToHex(kp.publicKey),
      envKey
    };
  }

  // ---------------- RFC 8439 ChaCha20-Poly1305 AEAD ----------------
  function chacha20Block(key32, counter, nonce12) {
    const kdv = new DataView(key32.buffer, key32.byteOffset, 32);
    const ndv = new DataView(nonce12.buffer, nonce12.byteOffset, 12);

    const st = new Uint32Array(16);
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) st[4 + i] = kdv.getUint32(i * 4, true);
    st[12] = counter >>> 0;
    for (let i = 0; i < 3; i++) st[13 + i] = ndv.getUint32(i * 4, true);

    const w = new Uint32Array(st);
    function qr(a, b, c, d) {
      w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl(w[d] ^ w[a], 16);
      w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl(w[b] ^ w[c], 12);
      w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl(w[d] ^ w[a], 8);
      w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl(w[b] ^ w[c], 7);
    }

    for (let i = 0; i < 10; i++) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }

    const out = new Uint8Array(64);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 16; i++) {
      odv.setUint32(i * 4, (w[i] + st[i]) >>> 0, true);
    }
    return out;
  }

  function chacha20XOR(key32, startCounter, nonce12, inputBytes) {
    const out = new Uint8Array(inputBytes.length);
    let counter = startCounter >>> 0;
    for (let off = 0; off < inputBytes.length; off += 64) {
      const ks = chacha20Block(key32, counter, nonce12);
      counter = (counter + 1) >>> 0;
      const take = Math.min(64, inputBytes.length - off);
      for (let i = 0; i < take; i++) {
        out[off + i] = inputBytes[off + i] ^ ks[i];
      }
    }
    return out;
  }

  const P1305 = (1n << 130n) - 5n;

  function poly1305Mac(msgBytes, otk32) {
    const rArr = new Uint8Array(otk32.subarray(0, 16));
    rArr[3] &= 15; rArr[7] &= 15; rArr[11] &= 15; rArr[15] &= 15;
    rArr[4] &= 252; rArr[8] &= 252; rArr[12] &= 252;

    let r = 0n;
    let s = 0n;
    for (let i = 15; i >= 0; i--) {
      r = (r << 8n) | BigInt(rArr[i]);
      s = (s << 8n) | BigInt(otk32[16 + i]);
    }

    let acc = 0n;
    for (let off = 0; off < msgBytes.length; off += 16) {
      const take = Math.min(16, msgBytes.length - off);
      let n = 1n; // High 0x01 byte
      for (let i = take - 1; i >= 0; i--) {
        n = (n << 8n) | BigInt(msgBytes[off + i]);
      }
      acc = ((acc + n) * r) % P1305;
    }

    const tagBig = (acc + s) & ((1n << 128n) - 1n);
    const out = new Uint8Array(16);
    let v = tagBig;
    for (let i = 0; i < 16; i++) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

  function buildPoly1305AADInput(aadBytes, ctBytes) {
    const aadPad = (16 - (aadBytes.length % 16)) % 16;
    const ctPad = (16 - (ctBytes.length % 16)) % 16;
    const total = aadBytes.length + aadPad + ctBytes.length + ctPad + 16;
    const buf = new Uint8Array(total);
    let pos = 0;
    buf.set(aadBytes, pos); pos += aadBytes.length + aadPad;
    buf.set(ctBytes, pos); pos += ctBytes.length + ctPad;

    const dv = new DataView(buf.buffer);
    dv.setUint32(pos, aadBytes.length >>> 0, true);
    dv.setUint32(pos + 4, Math.floor(aadBytes.length / 4294967296) >>> 0, true);
    dv.setUint32(pos + 8, ctBytes.length >>> 0, true);
    dv.setUint32(pos + 12, Math.floor(ctBytes.length / 4294967296) >>> 0, true);
    return buf;
  }

  function sealChaCha20Poly1305(key32, nonce12, plainBytes, aadBytes) {
    const aad = aadBytes || new Uint8Array(0);
    const otk = chacha20Block(key32, 0, nonce12).subarray(0, 32);
    const ct = chacha20XOR(key32, 1, nonce12, plainBytes);
    const tag = poly1305Mac(buildPoly1305AADInput(aad, ct), otk);
    const out = new Uint8Array(ct.length + 16);
    out.set(ct, 0);
    out.set(tag, ct.length);
    return out;
  }

  function openChaCha20Poly1305(key32, nonce12, ctWithTag, aadBytes) {
    if (ctWithTag.length < 16) throw new Error("Ciphertext too short");
    const aad = aadBytes || new Uint8Array(0);
    const ctLen = ctWithTag.length - 16;
    const ct = ctWithTag.subarray(0, ctLen);
    const gotTag = ctWithTag.subarray(ctLen);

    const otk = chacha20Block(key32, 0, nonce12).subarray(0, 32);
    const wantTag = poly1305Mac(buildPoly1305AADInput(aad, ct), otk);

    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= gotTag[i] ^ wantTag[i];
    if (diff !== 0) {
      throw new Error("ChaCha20-Poly1305 authentication tag mismatch (corrupted or wrong key)");
    }
    return chacha20XOR(key32, 1, nonce12, ct);
  }

  function sealEnvelope(envKey32, clientPubHex, aadStr, obj) {
    const nonce = randomBytes(12);
    const plain = utf8Bytes(JSON.stringify(obj));
    const ct = sealChaCha20Poly1305(envKey32, nonce, plain, utf8Bytes(aadStr));
    return {
      client_public_key: clientPubHex || undefined,
      nonce: bytesToHex(nonce),
      ciphertext: bytesToBase64(ct)
    };
  }

  function openEnvelope(envKey32, envObj, aadStr) {
    const nonce = hexToBytes(envObj.nonce);
    const ct = base64ToBytes(envObj.ciphertext);
    const plain = openChaCha20Poly1305(envKey32, nonce, ct, utf8Bytes(aadStr));
    return JSON.parse(utf8Decode(plain));
  }

  function buildChunkNonce(baseNonce8Bytes, chunkIdx) {
    const n = new Uint8Array(12);
    n.set(baseNonce8Bytes.subarray(0, 8), 0);
    new DataView(n.buffer).setUint32(8, chunkIdx >>> 0, false);
    return n;
  }

  function buildChunkAAD(chunkIdx) {
    return utf8Bytes(`lanroom-chunk-v1:${chunkIdx}`);
  }

  // ---------------- Streaming BLAKE3 (256-bit) ----------------
  const B3_IV = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
  const CHUNK_START = 1;
  const CHUNK_END = 2;
  const PARENT = 4;
  const ROOT = 8;

  function b3Compress8(cv, blockWords, counterBig, blockLen, flags) {
    const s = new Uint32Array(16);
    s.set(cv, 0);
    s[8] = B3_IV[0]; s[9] = B3_IV[1]; s[10] = B3_IV[2]; s[11] = B3_IV[3];
    s[12] = Number(counterBig & 0xffffffffn) >>> 0;
    s[13] = Number((counterBig >> 32n) & 0xffffffffn) >>> 0;
    s[14] = blockLen >>> 0;
    s[15] = flags >>> 0;

    let m = new Uint32Array(blockWords);
    function g(a, b, c, d, mx, my) {
      s[a] = (s[a] + s[b] + mx) >>> 0;
      s[d] = rotr(s[d] ^ s[a], 16);
      s[c] = (s[c] + s[d]) >>> 0;
      s[b] = rotr(s[b] ^ s[c], 12);
      s[a] = (s[a] + s[b] + my) >>> 0;
      s[d] = rotr(s[d] ^ s[a], 8);
      s[c] = (s[c] + s[d]) >>> 0;
      s[b] = rotr(s[b] ^ s[c], 7);
    }

    for (let r = 0; r < 7; r++) {
      g(0, 4, 8, 12, m[0], m[1]);
      g(1, 5, 9, 13, m[2], m[3]);
      g(2, 6, 10, 14, m[4], m[5]);
      g(3, 7, 11, 15, m[6], m[7]);
      g(0, 5, 10, 15, m[8], m[9]);
      g(1, 6, 11, 12, m[10], m[11]);
      g(2, 7, 8, 13, m[12], m[13]);
      g(3, 4, 9, 14, m[14], m[15]);
      if (r < 6) {
        const next = new Uint32Array(16);
        for (let i = 0; i < 16; i++) next[i] = m[B3_PERM[i]];
        m = next;
      }
    }

    const out = new Uint32Array(8);
    for (let i = 0; i < 8; i++) out[i] = (s[i] ^ s[i + 8]) >>> 0;
    return out;
  }

  function bytesToWords16LE(buf64) {
    const words = new Uint32Array(16);
    const dv = new DataView(buf64.buffer, buf64.byteOffset, 64);
    for (let i = 0; i < 16; i++) words[i] = dv.getUint32(i * 4, true);
    return words;
  }

  function createChunkState(chunkCounterBig) {
    return {
      cv: new Uint32Array(B3_IV),
      chunkCounter: chunkCounterBig,
      block: new Uint8Array(64),
      blockLen: 0,
      blocksCompressed: 0,
      len() {
        return 64 * this.blocksCompressed + this.blockLen;
      },
      startFlag() {
        return this.blocksCompressed === 0 ? CHUNK_START : 0;
      },
      update(input) {
        let pos = 0;
        while (pos < input.length) {
          if (this.blockLen === 64) {
            const words = bytesToWords16LE(this.block);
            this.cv = b3Compress8(this.cv, words, this.chunkCounter, 64, this.startFlag());
            this.blocksCompressed += 1;
            this.block.fill(0);
            this.blockLen = 0;
          }
          const want = 64 - this.blockLen;
          const take = Math.min(want, input.length - pos);
          this.block.set(input.subarray(pos, pos + take), this.blockLen);
          this.blockLen += take;
          pos += take;
        }
      },
      output() {
        const padded = new Uint8Array(64);
        padded.set(this.block.subarray(0, this.blockLen));
        return {
          inputCV: this.cv,
          blockWords: bytesToWords16LE(padded),
          counter: this.chunkCounter,
          blockLen: this.blockLen,
          flags: this.startFlag() | CHUNK_END
        };
      }
    };
  }

  function outputChainingValue(o) {
    return b3Compress8(o.inputCV, o.blockWords, o.counter, o.blockLen, o.flags);
  }

  function parentOutput(leftCV, rightCV) {
    const blockWords = new Uint32Array(16);
    blockWords.set(leftCV, 0);
    blockWords.set(rightCV, 8);
    return {
      inputCV: new Uint32Array(B3_IV),
      blockWords,
      counter: 0n,
      blockLen: 64,
      flags: PARENT
    };
  }

  function createBlake3Hasher() {
    let chunkState = createChunkState(0n);
    const cvStack = [];

    function addChunkCV(newCV, totalChunksBig) {
      let tc = totalChunksBig;
      while ((tc & 1n) === 0n) {
        const left = cvStack.pop();
        newCV = outputChainingValue(parentOutput(left, newCV));
        tc >>= 1n;
      }
      cvStack.push(newCV);
    }

    return {
      update(bytes) {
        let pos = 0;
        while (pos < bytes.length) {
          if (chunkState.len() === 1024) {
            const chunkCV = outputChainingValue(chunkState.output());
            const totalChunks = chunkState.chunkCounter + 1n;
            addChunkCV(chunkCV, totalChunks);
            chunkState = createChunkState(totalChunks);
          }
          const want = 1024 - chunkState.len();
          const take = Math.min(want, bytes.length - pos);
          chunkState.update(bytes.subarray(pos, pos + take));
          pos += take;
        }
      },
      digestHex() {
        let out = chunkState.output();
        let idx = cvStack.length;
        while (idx > 0) {
          idx -= 1;
          out = parentOutput(cvStack[idx], outputChainingValue(out));
        }
        const rootWords = b3Compress8(out.inputCV, out.blockWords, out.counter, out.blockLen, out.flags | ROOT);
        const rootBytes = new Uint8Array(32);
        const dv = new DataView(rootBytes.buffer);
        for (let i = 0; i < 8; i++) dv.setUint32(i * 4, rootWords[i], true);
        return bytesToHex(rootBytes);
      }
    };
  }

  async function hashFileBlake3(file, onProgress) {
    const hasher = createBlake3Hasher();
    const sliceSize = 4 * 1024 * 1024;
    let offset = 0;
    while (offset < file.size) {
      const end = Math.min(offset + sliceSize, file.size);
      const buf = await file.slice(offset, end).arrayBuffer();
      hasher.update(new Uint8Array(buf));
      offset = end;
      if (onProgress) onProgress(offset, file.size);
    }
    return hasher.digestHex();
  }

  const exported = {
    utf8Bytes,
    utf8Decode,
    sha256Bytes,
    bytesToHex,
    hexToBytes,
    bytesToBase64,
    base64ToBytes,
    randomBytes,
    hmacSha256Hex,
    pbkdf2Sha256,
    deriveAuthToken,
    deriveRoomMasterKey,
    x25519GenerateKeypair,
    x25519ScalarMult,
    createEphemeralEnvelopeChannel,
    sealChaCha20Poly1305,
    openChaCha20Poly1305,
    sealEnvelope,
    openEnvelope,
    buildChunkNonce,
    buildChunkAAD,
    createBlake3Hasher,
    hashFileBlake3
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  global.LanRoomCrypto = exported;
})(typeof window !== "undefined" ? window : globalThis);
