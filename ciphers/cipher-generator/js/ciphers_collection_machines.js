// ============================================================================
// Machines and byte-level ciphers from the misc-crypto-mysteries collection,
// registered with the stage framework of js/ciphers_collection.js (load that
// first): Enigma M4 (naval, 4 rotors), SIGABA (CSP-889 / CSP-2900), Hagelin
// M-209 (checked against the m209 Python package's test vectors), RC4 and
// repeating-key XOR on bytes, AES-256-CBC in the OpenSSL/CryptoJS passphrase
// format, textbook RSA on letter numbers, MD5 per word, and Brainfuck.
//
// Fidelity (checked in scripts/test_ciphers_collection.js):
//   Enigma M4   with the Beta wheel at A (ring 1) and the thin B reflector it
//               must equal Enigma I with reflector B (ciphers.js, which is
//               itself checked against an external Enigma vector); likewise
//               Gamma + thin C = reflector C.
//   SIGABA      a port of the JS simulator in misc-crypto-mysteries
//               sigaba-csp-889-part-3/work/sigaba.js (itself a port of Nils
//               Kopal's Sigaba.java for MysteryTwister C3); it decrypts that
//               challenge's 200-letter ciphertext with the recovered key.
//   AES / MD5   FIPS-197 and RFC 1321 test vectors, and ciphertext made by
//               `openssl enc -aes-256-cbc -md md5` with a fixed salt.
//   RC4         the "Key" / "Plaintext" vector.
// ============================================================================
(function (global) {
  'use strict';

  const L = global.CipherLib;
  const { ALPHABET, mod, letterNum, numLetter, onlyLetters, randInt, randChoice, shuffled } = L;
  const K = L.collection;
  const { stage, standalone } = K;
  const { utf8, fromUtf8, b64enc, b64dec, B64_STD, toInt, oneOf, needWord, F, squash, trimText, randomWord } = K.helpers;

  const hexOf = (bytes) => bytes.map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const bytesOfHex = (s) => (String(s).replace(/[^0-9A-Fa-f]/g, '').match(/../g) || []).map((h) => parseInt(h, 16));

  // ---------------------------------------------------------------------
  // Enigma M4 (Kriegsmarine): thin reflector, Beta/Gamma fourth wheel (never
  // steps), rotors I-VIII (VI-VIII turn over at Z and M).
  // ---------------------------------------------------------------------
  const M4_ROTORS = {
    I: 'EKMFLGDQVZNTOWYHXUSPAIBRCJ', II: 'AJDKSIRUXBLHWTMCQGZNPYFVOE', III: 'BDFHJLCPRTXVZNYEIWGAKMUSQO',
    IV: 'ESOVPZJAYQUIRHXLNFTGKDCMWB', V: 'VZBRGITYUPSDNHLXAWMJQOFECK', VI: 'JPGVOUMFYQBENHZRDKASXLICTW',
    VII: 'NZJHGRCXMYSWBOUFAIVLPEKQDT', VIII: 'FKQHTLXOCBJSPDZRAMEWNIUYGV',
  };
  const M4_NOTCHES = { I: 'Q', II: 'E', III: 'V', IV: 'J', V: 'Z', VI: 'ZM', VII: 'ZM', VIII: 'ZM' };
  const M4_GREEK = { BETA: 'LEYJVCNIXWPBQMDRTAKZGFUHOS', GAMMA: 'FSOKANUERHMBTIYCWLQPZXVGJD' };
  const M4_REFLECTORS = { B: 'ENKQAUYWJICOPBLMDXZVFTHRGS', C: 'RDOBJNTKVEHMLFCWZAXGYIPSUQ' };
  const wiringOf = (s) => { const f = s.split('').map(letterNum); const inv = new Array(26); f.forEach((v, i) => { inv[v] = i; }); return { f, inv }; };

  function m4Process(text, k) {
    const wheels = [wiringOf(M4_GREEK[k.greek])].concat(k.rotors.map((r) => wiringOf(M4_ROTORS[r])));
    const notches = [''].concat(k.rotors.map((r) => M4_NOTCHES[r]));
    const refl = M4_REFLECTORS[k.reflector].split('').map(letterNum);
    const pos = k.positions.slice(), ring = k.rings.map((r) => r - 1);
    const plug = Array.from({ length: 26 }, (_, i) => i);
    k.plugs.forEach(([a, b]) => { plug[a] = b; plug[b] = a; });
    const at = (i) => notches[i].includes(ALPHABET[pos[i]]);
    const through = (i, c, dir) => { const off = pos[i] - ring[i]; return mod(wheels[i][dir][mod(c + off, 26)] - off, 26); };
    let out = '';
    for (const ch of text) {
      const stepL = at(2), stepM = at(3) || at(2);
      if (stepL) pos[1] = (pos[1] + 1) % 26;
      if (stepM) pos[2] = (pos[2] + 1) % 26;
      pos[3] = (pos[3] + 1) % 26;
      let c = plug[letterNum(ch)];
      for (let i = 3; i >= 0; i--) c = through(i, c, 'f');
      c = refl[c];
      for (let i = 0; i <= 3; i++) c = through(i, c, 'inv');
      out += numLetter(plug[c]);
    }
    return out;
  }
  function parsePlugs(s) {
    const pairs = String(s || '').toUpperCase().split(/[^A-Z]+/).filter(Boolean);
    const used = new Set();
    return pairs.map((p) => {
      if (p.length !== 2 || p[0] === p[1] || used.has(p[0]) || used.has(p[1])) throw new Error(`Bad plugboard pair "${p}".`);
      used.add(p[0]); used.add(p[1]);
      return [letterNum(p[0]), letterNum(p[1])];
    });
  }
  function randomPlugs(n) {
    const letters = shuffled(ALPHABET.split(''));
    return Array.from({ length: n }, (_, i) => letters[2 * i] + letters[2 * i + 1]).join(' ');
  }
  stage('enigma_m4', {
    name: 'Enigma M4', lp: true,
    fields: [
      F.text('rotors', 'Wheels, left to right: Beta or Gamma, then three of I-VIII (e.g. Beta-II-IV-I)', 'Beta-II-IV-I'),
      F.text('rings', 'Ring settings, left to right (1-26, four numbers)', '1-1-1-22'),
      F.text('positions', 'Start positions, left to right (four letters)', 'VJNA'),
      F.text('reflector', 'Thin reflector: B or C', 'B'),
      F.text('plugboard', 'Plugboard pairs (e.g. AT BL DF), or blank', 'AT BL DF GJ'),
    ],
    random: () => {
      const r = shuffled(Object.keys(M4_ROTORS)).slice(0, 3);
      return {
        rotors: [randChoice(['Beta', 'Gamma'])].concat(r).join('-'),
        rings: Array.from({ length: 4 }, () => randInt(1, 26)).join('-'),
        positions: Array.from({ length: 4 }, () => ALPHABET[randInt(0, 25)]).join(''),
        reflector: Math.random() < 0.8 ? 'B' : 'C',
        plugboard: randomPlugs(10),
      };
    },
    parse: (v) => {
      const parts = String(v.rotors || '').toUpperCase().split(/[^A-Z]+/).filter(Boolean);
      if (parts.length !== 4 || !M4_GREEK[parts[0]] || parts.slice(1).some((p) => !M4_ROTORS[p])) throw new Error('Wheels must be Beta or Gamma followed by three of I-VIII.');
      if (new Set(parts.slice(1)).size !== 3) throw new Error('The three rotors must differ.');
      const rings = String(v.rings || '').split(/[^0-9]+/).filter(Boolean).map(Number);
      if (rings.length !== 4 || rings.some((r) => r < 1 || r > 26)) throw new Error('Give four ring settings 1-26.');
      const positions = onlyLetters(v.positions);
      if (positions.length !== 4) throw new Error('Give four start letters.');
      const reflector = String(v.reflector || 'B').trim().toUpperCase().replace(/[^BC]/g, '');
      if (reflector.length !== 1) throw new Error('Reflector must be B or C.');
      return { greek: parts[0], rotors: parts.slice(1), rings, positions: positions.split('').map(letterNum), reflector, plugs: parsePlugs(v.plugboard), plugText: squash(String(v.plugboard || '').toUpperCase()) };
    },
    info: (k) => `${k.greek}-${k.rotors.join('-')} rings=${k.rings.join('-')} pos=${k.positions.map(numLetter).join('')} UKW=${k.reflector}-thin plugs=${k.plugText || 'none'}`,
    enc: m4Process,
    dec: m4Process,
  });

  // ---------------------------------------------------------------------
  // SIGABA (ECM Mark II) as simulated for MysteryTwister C3: 5 cipher, 5
  // control and 5 index rotors. Key string = cipher rotors (5 x digit+N/R),
  // control rotors (5 x digit+N/R), index rotors (5 digits 0-4), cipher
  // positions (5 letters), control positions (5 letters), index positions
  // (5 digits).
  // ---------------------------------------------------------------------
  const SIGABA = (() => {
    const WIR = ['YCHLQSUGBDIXNZKERPVJTAWFOM', 'INPXBWETGUYSAOCHVLDMQKZJFR', 'WNDRIOZPTAXHFJYQBMSVEKUCGL',
      'TZGHOBKRVUXLQDMPNFWCJYEIAS', 'YWTAHRQJVLCEXUNGBIPZMSDFOK', 'QSLRBTEKOGAICFWYVMHJNXZUDP',
      'CHJDQIGNBSAKVTUOXFWLEPRMZY', 'CDFAJXTIMNBEQHSUGRYLWZKVPO', 'XHFESZDNRBCGKQIJLTVMUOYAPW',
      'EZJQXMOGYTCSFRIUPVNADLHWBK'];
    const IDXW = [[7, 5, 9, 1, 4, 8, 2, 6, 3, 0], [3, 8, 1, 0, 5, 9, 2, 7, 6, 4], [4, 0, 8, 6, 1, 5, 3, 2, 9, 7],
      [3, 9, 8, 0, 5, 2, 6, 1, 7, 4], [6, 4, 9, 7, 1, 3, 5, 2, 8, 0]];
    const IN889 = [9, 1, 2, 3, 3, 4, 4, 4, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8];
    const IN2900 = [9, 1, 2, 3, 3, 4, 4, 4, 5, 5, 5, 6, 6, 6, 6, -1, -1, -1, 7, 7, 0, 0, 8, 8, 8, 8];
    const OUT = [1, 5, 5, 4, 4, 3, 3, 2, 2, 1];
    const W = WIR.map((s) => [...s].map((c) => c.charCodeAt(0) - 65));
    const WI = W.map((w) => { const r = new Array(26); w.forEach((v, i) => { r[v] = i; }); return r; });
    const m26 = (x) => ((x % 26) + 26) % 26;
    const l2r = (r, rev, p, x) => (!rev ? m26(W[r][(x + p) % 26] - p) : m26(p - WI[r][m26(p - x)]));
    const r2l = (r, rev, p, x) => (!rev ? m26(WI[r][(x + p) % 26] - p) : m26(p - W[r][m26(p - x)]));
    const adv = (rev, revm, p) => ((rev ^ revm) ? (p + 1) % 26 : (p + 25) % 26);
    const KEY_RE = /^([0-9][NR]){10}[0-4]{5}[A-Z]{10}[0-9]{5}$/;
    function parseKey(k) {
      k = String(k || '').trim().toUpperCase();
      if (!KEY_RE.test(k)) throw new Error('SIGABA key must look like 0R1N2N3N4R5N6N7R8N9N01234ABCDEFGHIJ01234.');
      const Kk = { cr: [], crev: [], kr: [], krev: [], ir: [], cp: [], kp: [], ip: [], text: k };
      for (let i = 0; i < 5; i++) {
        Kk.cr.push(+k[2 * i]); Kk.crev.push(k[2 * i + 1] === 'R');
        Kk.kr.push(+k[10 + 2 * i]); Kk.krev.push(k[11 + 2 * i] === 'R');
        Kk.ir.push(+k[20 + i]); Kk.cp.push(k.charCodeAt(25 + i) - 65); Kk.kp.push(k.charCodeAt(30 + i) - 65); Kk.ip.push(+k[35 + i]);
      }
      return Kk;
    }
    function run(Kk, text, decrypt, model) {
      const cp = Kk.cp.slice(), kp = Kk.kp.slice();
      const idx = (c) => { for (let r = 0; r < 5; r++) c = (IDXW[Kk.ir[r]][(c + Kk.ip[r]) % 10] - Kk.ip[r] + 10) % 10; return c; };
      const ctl = (c) => { for (let r = 4; r >= 0; r--) c = r2l(Kk.kr[r], Kk.krev[r], kp[r], c); return c; };
      let out = '';
      for (const ch of text) {
        let c = ch.charCodeAt(0) - 65;
        if (decrypt) for (let r = 4; r >= 0; r--) c = r2l(Kk.cr[r], Kk.crev[r], cp[r], c);
        else for (let r = 0; r <= 4; r++) c = l2r(Kk.cr[r], Kk.crev[r], cp[r], c);
        out += String.fromCharCode(65 + c);
        let mv = 0;
        for (let i = model === 889 ? 5 : 3; i <= 8; i++) {
          const o = ctl(i);
          const ii = model === 889 ? IN889[o] : IN2900[o];
          if (ii === -1) continue;
          mv |= 1 << (OUT[idx(ii)] - 1);
        }
        for (let i = 0; i < 5; i++) if ((mv >> i) & 1) cp[i] = adv(Kk.crev[i], model === 2900 && (i === 1 || i === 3), cp[i]);
        if (kp[2] === 14) { if (kp[3] === 14) kp[1] = adv(Kk.krev[1], false, kp[1]); kp[3] = adv(Kk.krev[3], false, kp[3]); }
        kp[2] = adv(Kk.krev[2], false, kp[2]);
      }
      return out;
    }
    function randomKey() {
      const p = shuffled([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
      const nr = () => (Math.random() < 0.5 ? 'N' : 'R');
      const rotors = p.map((d) => d + nr()).join('');
      const index = shuffled([0, 1, 2, 3, 4]).join('');
      const letters = (n) => Array.from({ length: n }, () => ALPHABET[randInt(0, 25)]).join('');
      return rotors + index + letters(10) + Array.from({ length: 5 }, () => randInt(0, 9)).join('');
    }
    return { parseKey, run, randomKey };
  })();
  L.sigaba = SIGABA;
  stage('sigaba', {
    name: 'SIGABA', lp: true,
    fields: [
      F.num('model', 'Model: 889 (CSP-889) or 2900 (CSP-2900)', 889, 2900, 889),
      F.text('key', 'Key: cipher rotors, control rotors (digit + N/R each), index rotors, cipher, control and index positions', '6R1R9R5R3N8N4N7N0N2N23104NNSANIKVTI75378'),
    ],
    random: () => ({ model: Math.random() < 0.7 ? '889' : '2900', key: SIGABA.randomKey() }),
    parse: (v) => {
      const model = toInt(v.model || '889', 'Model', 889, 2900);
      if (model !== 889 && model !== 2900) throw new Error('Model must be 889 or 2900.');
      return Object.assign(SIGABA.parseKey(v.key), { model });
    },
    info: (k) => `CSP-${k.model} key=${k.text}`,
    enc: (s, k) => SIGABA.run(k, s, false, k.model),
    dec: (s, k) => SIGABA.run(k, s, true, k.model),
  });

  // ---------------------------------------------------------------------
  // Byte ciphers: RC4 and repeating-key XOR (UTF-8 bytes in, hex out).
  // ---------------------------------------------------------------------
  function rc4Stream(keyBytes, n) {
    const S = Array.from({ length: 256 }, (_, i) => i);
    for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + keyBytes[i % keyBytes.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
    const out = [];
    for (let k = 0, i = 0, j = 0; k < n; k++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; out.push(S[(S[i] + S[j]) & 255]); }
    return out;
  }
  const passField = F.text('key', 'Key / passphrase', 'e.g. Zombies');
  const passParse = (v) => { const key = String(v.key == null ? '' : v.key); if (!key) throw new Error('The key must not be empty.'); return { key, bytes: utf8(key) }; };
  stage('rc4', {
    name: 'RC4', accepts: 'text', emits: 'text',
    fields: [passField],
    random: () => ({ key: randomWord(5, 10) }),
    parse: passParse,
    info: (k) => `key=${k.key}`,
    enc: (s, k) => { const b = utf8(s); const ks = rc4Stream(k.bytes, b.length); return hexOf(b.map((x, i) => x ^ ks[i])); },
    dec: (s, k) => { const b = bytesOfHex(s); const ks = rc4Stream(k.bytes, b.length); return fromUtf8(b.map((x, i) => x ^ ks[i])); },
    ctNorm: (s) => s.replace(/[^0-9A-Fa-f]/g, ''),
    ratio: 2,
  });
  stage('xor', {
    name: 'Repeating-Key XOR', accepts: 'text', emits: 'text',
    fields: [passField, F.text('format', 'Output: hex or binary', 'hex')],
    random: () => ({ key: randomWord(3, 8).toLowerCase(), format: Math.random() < 0.7 ? 'hex' : 'binary' }),
    parse: (v) => Object.assign(passParse(v), { format: oneOf(v.format || 'hex', 'Output', ['hex', 'binary']) }),
    info: (k) => `key=${k.key} output=${k.format}`,
    enc: (s, k) => {
      const b = utf8(s).map((x, i) => x ^ k.bytes[i % k.bytes.length]);
      return k.format === 'hex' ? hexOf(b) : b.map((x) => x.toString(2).padStart(8, '0')).join(' ');
    },
    dec: (s, k) => {
      const b = k.format === 'hex' ? bytesOfHex(s) : (s.replace(/[^01]/g, '').match(/.{8}/g) || []).map((x) => parseInt(x, 2));
      return fromUtf8(b.map((x, i) => x ^ k.bytes[i % k.bytes.length]));
    },
    ctNorm: trimText,
    ratio: 2,
  });

  // ---------------------------------------------------------------------
  // MD5 (RFC 1321)
  // ---------------------------------------------------------------------
  const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0);
  function md5(msg) {
    const bytes = msg.slice();
    const bitLen = msg.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (let i = 0; i < 8; i++) bytes.push(Math.floor(bitLen / Math.pow(2, 8 * i)) & 255);
    let a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476;
    const M = new Array(16);
    for (let off = 0; off < bytes.length; off += 64) {
      for (let j = 0; j < 16; j++) M[j] = bytes[off + 4 * j] | (bytes[off + 4 * j + 1] << 8) | (bytes[off + 4 * j + 2] << 16) | (bytes[off + 4 * j + 3] << 24);
      let A = a0, B = b0, Cc = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let f, g;
        if (i < 16) { f = (B & Cc) | (~B & D); g = i; }
        else if (i < 32) { f = (D & B) | (~D & Cc); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = B ^ Cc ^ D; g = (3 * i + 5) % 16; }
        else { f = Cc ^ (B | ~D); g = (7 * i) % 16; }
        f = (f + A + MD5_K[i] + M[g]) | 0;
        const sh = MD5_S[(i >> 4) * 4 + (i % 4)];
        A = D; D = Cc; Cc = B;
        B = (B + ((f << sh) | (f >>> (32 - sh)))) | 0;
      }
      a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + Cc) | 0; d0 = (d0 + D) | 0;
    }
    const out = [];
    [a0, b0, c0, d0].forEach((v) => { for (let i = 0; i < 4; i++) out.push((v >>> (8 * i)) & 255); });
    return out;
  }
  const md5Hex = (s) => hexOf(md5(utf8(s))).toLowerCase();
  let md5Lookup = null;
  function md5Table() {
    if (md5Lookup) return md5Lookup;
    md5Lookup = new Map();
    const add = (w) => { const lw = w.toLowerCase(); md5Lookup.set(md5Hex(lw), w.toUpperCase()); };
    (global.CIPHERGEN_CORPORA || []).forEach((e) => new Set(e.text.split(' ')).forEach((w) => { if (w) add(w); }));
    (global.CIPHERGEN_DICTIONARY_TOP80 || []).slice(0, 30000).forEach(add);
    return md5Lookup;
  }
  stage('md5_words', {
    name: 'MD5 per Word', accepts: 'words', emits: 'text',
    info: () => 'MD5 of each lower-case word',
    enc: (s) => s.split(' ').filter(Boolean).map((w) => md5Hex(w.toLowerCase())).join(' '),
    dec: (s) => {
      const t = md5Table();
      const hexes = s.replace(/[^0-9a-fA-F]/g, '').toLowerCase().match(/.{32}/g) || [];
      return hexes.map((h) => t.get(h) || '?').join(' ');
    },
    ctNorm: trimText,
    ratio: 6,
  });

  // ---------------------------------------------------------------------
  // AES (FIPS-197), CBC with PKCS#7, OpenSSL "Salted__" passphrase format
  // (EVP_BytesToKey with MD5, as `openssl enc -md md5` and CryptoJS use).
  // ---------------------------------------------------------------------
  const SBOX = new Array(256), INV_SBOX = new Array(256);
  (function buildSbox() {
    const rotl8 = (x, s) => ((x << s) | (x >>> (8 - s))) & 255;
    let p = 1, q = 1;
    do {
      p = (p ^ ((p << 1) & 255) ^ (p & 0x80 ? 0x1b : 0)) & 255;
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 0x80) q ^= 0x09;
      SBOX[p] = (q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63) & 255;
    } while (p !== 1);
    SBOX[0] = 0x63;
    SBOX.forEach((v, i) => { INV_SBOX[v] = i; });
  })();
  const xt = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 255;
  function gmul(a, b) { let r = 0; while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; } return r; }
  function aesExpand(key) {
    const Nk = key.length / 4, Nr = Nk + 6;
    const w = [];
    for (let i = 0; i < Nk; i++) w.push(key.slice(4 * i, 4 * i + 4));
    let rcon = 1;
    for (let i = Nk; i < 4 * (Nr + 1); i++) {
      let t = w[i - 1].slice();
      if (i % Nk === 0) { t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; rcon = xt(rcon); }
      else if (Nk > 6 && i % Nk === 4) t = t.map((b) => SBOX[b]);
      w.push(w[i - Nk].map((b, j) => b ^ t[j]));
    }
    const rk = [];
    for (let r = 0; r <= Nr; r++) rk.push([].concat(w[4 * r], w[4 * r + 1], w[4 * r + 2], w[4 * r + 3]));
    return { rk, Nr };
  }
  function aesBlock(blk, ks, inverse) {
    let s = blk.map((b, i) => b ^ ks.rk[inverse ? ks.Nr : 0][i]);
    const shift = (st, dir) => st.map((_, i) => { const r = i % 4, c = Math.floor(i / 4); return st[r + 4 * ((c + dir * r + 16) % 4)]; });
    const mix = (st, m) => {
      const out = new Array(16);
      for (let c = 0; c < 4; c++) {
        const a = st.slice(4 * c, 4 * c + 4);
        for (let r = 0; r < 4; r++) out[4 * c + r] = gmul(a[0], m[(4 - r) % 4]) ^ gmul(a[1], m[(5 - r) % 4]) ^ gmul(a[2], m[(6 - r) % 4]) ^ gmul(a[3], m[(7 - r) % 4]);
      }
      return out;
    };
    const MIX = [2, 3, 1, 1], INV_MIX = [14, 11, 13, 9];
    for (let round = 1; round <= ks.Nr; round++) {
      const rkey = ks.rk[inverse ? ks.Nr - round : round];
      if (!inverse) {
        s = shift(s.map((b) => SBOX[b]), 1);
        if (round !== ks.Nr) s = mix(s, MIX);
        s = s.map((b, i) => b ^ rkey[i]);
      } else {
        s = shift(s, -1).map((b) => INV_SBOX[b]).map((b, i) => b ^ rkey[i]);
        if (round !== ks.Nr) s = mix(s, INV_MIX);
      }
    }
    return s;
  }
  function evpBytesToKey(pass, salt, keyLen, ivLen) {
    let d = [], prev = [];
    while (d.length < keyLen + ivLen) { prev = md5(prev.concat(pass, salt)); d = d.concat(prev); }
    return { key: d.slice(0, keyLen), iv: d.slice(keyLen, keyLen + ivLen) };
  }
  const SALTED = utf8('Salted__');
  function aesCbcEncrypt(bytes, key, iv) {
    const ks = aesExpand(key);
    const pad = 16 - (bytes.length % 16);
    const p = bytes.concat(new Array(pad).fill(pad));
    let prev = iv;
    const out = [];
    for (let i = 0; i < p.length; i += 16) { prev = aesBlock(p.slice(i, i + 16).map((b, j) => b ^ prev[j]), ks, false); out.push(...prev); }
    return out;
  }
  function aesCbcDecrypt(bytes, key, iv) {
    const ks = aesExpand(key);
    let prev = iv;
    const out = [];
    for (let i = 0; i + 16 <= bytes.length; i += 16) { const blk = bytes.slice(i, i + 16); out.push(...aesBlock(blk, ks, true).map((b, j) => b ^ prev[j])); prev = blk; }
    const pad = out[out.length - 1];
    if (!(pad >= 1 && pad <= 16) || out.slice(out.length - pad).some((b) => b !== pad)) throw new Error('Bad padding: wrong passphrase?');
    return out.slice(0, out.length - pad);
  }
  stage('aes_openssl', {
    name: 'AES-256-CBC (OpenSSL passphrase)', accepts: 'text', emits: 'text',
    fields: [F.text('key', 'Passphrase', 'e.g. secret'), F.text('salt', 'Salt: 16 hex digits (blank = new random salt each time)', '')],
    random: () => ({ key: randomWord(5, 12).toLowerCase(), salt: '' }),
    parse: (v) => {
      const key = String(v.key == null ? '' : v.key);
      if (!key) throw new Error('The passphrase must not be empty.');
      const salt = String(v.salt || '').trim();
      if (salt && !/^[0-9A-Fa-f]{16}$/.test(salt)) throw new Error('The salt must be 16 hex digits (or blank).');
      return { key, salt: salt ? bytesOfHex(salt) : null };
    },
    info: (k) => `passphrase=${k.key}${k.salt ? ' salt=' + hexOf(k.salt) : ''} (EVP_BytesToKey MD5)`,
    enc: (s, k) => {
      const salt = k.salt || Array.from({ length: 8 }, () => randInt(0, 255));
      const { key, iv } = evpBytesToKey(utf8(k.key), salt, 32, 16);
      return b64enc(SALTED.concat(salt, aesCbcEncrypt(utf8(s), key, iv)), B64_STD);
    },
    dec: (s, k) => {
      const b = b64dec(s.replace(/\s+/g, ''), B64_STD);
      if (b.length < 32 || fromUtf8(b.slice(0, 8)) !== 'Salted__') throw new Error('Expected OpenSSL "Salted__" data (Base64 starting U2FsdGVkX1).');
      const { key, iv } = evpBytesToKey(utf8(k.key), b.slice(8, 16), 32, 16);
      return fromUtf8(aesCbcDecrypt(b.slice(16), key, iv));
    },
    ctNorm: (s) => s.replace(/\s+/g, ''),
    ratio: 1.4,
  });

  // ---------------------------------------------------------------------
  // Textbook RSA on letter numbers (A=1 ... Z=26), no padding.
  // ---------------------------------------------------------------------
  const isPrime = (n) => { if (n < 2) return false; for (let d = 2; d * d <= n; d++) if (n % d === 0) return false; return true; };
  const gcd = (a, b) => (b ? gcd(b, a % b) : a);
  function modPow(b, e, m) { let r = 1n, x = BigInt(b) % BigInt(m), y = BigInt(e); const M = BigInt(m); while (y > 0n) { if (y & 1n) r = (r * x) % M; x = (x * x) % M; y >>= 1n; } return Number(r); }
  function modInv(a, m) { let [g, x] = [a, 1], [g1, x1] = [m, 0]; while (g1) { const q = Math.floor(g / g1); [g, g1] = [g1, g - q * g1]; [x, x1] = [x1, x - q * x1]; } return ((x % m) + m) % m; }
  const SMALL_PRIMES = [11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97];
  stage('rsa_letters', {
    name: 'Textbook RSA', emits: 'text',
    fields: [F.num('p', 'Prime p', 2, 1000003, 61), F.num('q', 'Prime q', 2, 1000003, 53), F.num('e', 'Public exponent e (coprime with (p-1)(q-1))', 3, 1000000, 17)],
    random: () => {
      const [p, q] = shuffled(SMALL_PRIMES).slice(0, 2);
      const phi = (p - 1) * (q - 1);
      const e = randChoice([3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37].filter((x) => gcd(x, phi) === 1));
      return { p: String(p), q: String(q), e: String(e) };
    },
    parse: (v) => {
      const p = toInt(v.p, 'p', 2, 1000003), q = toInt(v.q, 'q', 2, 1000003), e = toInt(v.e, 'e', 3, 1000000);
      if (!isPrime(p) || !isPrime(q) || p === q) throw new Error('p and q must be two different primes.');
      const n = p * q, phi = (p - 1) * (q - 1);
      if (n <= 27) throw new Error('n = pq must be larger than 27.');
      if (gcd(e, phi) !== 1) throw new Error('e must be coprime with (p-1)(q-1).');
      return { p, q, e, n, d: modInv(e, phi) };
    },
    info: (k) => `n=${k.n} e=${k.e} (p=${k.p} q=${k.q} d=${k.d})`,
    enc: (s, k) => s.split('').map((ch) => String(modPow(letterNum(ch) + 1, k.e, k.n))).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((c) => { const m = modPow(+c, k.d, k.n); return m >= 1 && m <= 26 ? ALPHABET[m - 1] : '?'; }).join(''),
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
    ratio: 4,
  });

  // ---------------------------------------------------------------------
  // Brainfuck: a program that prints the plaintext.
  // ---------------------------------------------------------------------
  function bfProgram(bytes) {
    let cur = 0, out = '';
    for (const b of bytes) {
      const diff = b - cur, n = Math.abs(diff), sign = diff > 0 ? '+' : '-';
      if (n >= 16) {
        const f = Math.floor(Math.sqrt(n)), q = Math.floor(n / f), r = n - f * q;
        out += '>' + '+'.repeat(q) + '[<' + sign.repeat(f) + '>-]<' + sign.repeat(r);
      } else out += sign.repeat(n);
      out += '.';
      cur = b;
    }
    return out;
  }
  function bfRun(code) {
    const prog = code.replace(/[^+\-<>[\].,]/g, '');
    const jump = new Array(prog.length), stack = [];
    for (let i = 0; i < prog.length; i++) {
      if (prog[i] === '[') stack.push(i);
      else if (prog[i] === ']') { if (!stack.length) throw new Error('Unbalanced ]'); const j = stack.pop(); jump[i] = j; jump[j] = i; }
    }
    if (stack.length) throw new Error('Unbalanced [');
    const tape = new Uint8Array(30000), out = [];
    let ptr = 0, steps = 0;
    for (let i = 0; i < prog.length; i++) {
      if (++steps > 2e7) throw new Error('Program ran too long.');
      const c = prog[i];
      if (c === '+') tape[ptr]++; else if (c === '-') tape[ptr]--; else if (c === '>') ptr++; else if (c === '<') ptr--;
      else if (c === '.') out.push(tape[ptr]);
      else if (c === '[' && !tape[ptr]) i = jump[i]; else if (c === ']' && tape[ptr]) i = jump[i];
      if (ptr < 0 || ptr >= 30000) throw new Error('Pointer left the tape.');
    }
    return out;
  }
  stage('brainfuck', {
    name: 'Brainfuck', accepts: 'text', emits: 'text',
    info: () => 'program printing the text',
    enc: (s) => bfProgram(utf8(s)),
    dec: (s) => fromUtf8(bfRun(s)),
    ctNorm: (s) => s.replace(/[^+\-<>[\].,]/g, ''),
    ratio: 12,
  });

  // ---------------------------------------------------------------------
  // Hagelin M-209 (pin-and-lug), following Brian Neal's m209 Python package
  // (github.com/gremmie/m209): six key wheels of 26, 25, 23, 21, 19, 17
  // letters, each read at a guide position 15, 14, 13, 12, 11, 10 letters
  // past the displayed one; a drum of 27 bars with two lugs each (0 =
  // neutral, 1-6 = wheel). The kick count k is the number of bars with a lug
  // against an effective pin; C = (k - 1 - P) mod 26 (self-reciprocal); all
  // wheels step after every letter. A space is enciphered as Z, and Z
  // deciphers to a space. Output in 5-letter groups.
  // ---------------------------------------------------------------------
  const M209_WHEELS = ['ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'ABCDEFGHIJKLMNOPQRSTUVXYZ', 'ABCDEFGHIJKLMNOPQRSTUVX',
    'ABCDEFGHIJKLMNOPQRSTU', 'ABCDEFGHIJKLMNOPQRS', 'ABCDEFGHIJKLMNOPQ'];
  const M209_GUIDE = [15, 14, 13, 12, 11, 10];
  function m209ParseLugs(s) {
    const bars = [];
    for (const tok of String(s || '').trim().split(/[\s,]+/).filter(Boolean)) {
      const m = /^([0-6])-([0-6])(?:\*(\d+))?$/.exec(tok);
      if (!m) throw new Error(`Lug settings look like 1-0 2-0*4 0-3 ... (got "${tok}").`);
      const a = +m[1], b = +m[2], r = m[3] ? +m[3] : 1;
      if (a && b && a === b) throw new Error(`Both lugs of a bar cannot sit on the same wheel ("${tok}").`);
      const wheels = [a, b].filter(Boolean).map((x) => x - 1);
      for (let i = 0; i < r; i++) bars.push(wheels);
    }
    if (bars.length > 27) throw new Error(`The drum has 27 bars; the lug settings give ${bars.length}.`);
    return bars;
  }
  function m209LugText(bars) {
    const counts = new Map();
    bars.forEach((w) => {
      const a = w.length === 2 ? Math.min(w[0], w[1]) + 1 : w.length ? w[0] + 1 : 0;
      const b = w.length === 2 ? Math.max(w[0], w[1]) + 1 : 0;
      const key = w.length === 1 ? `${a}-0` : `${a}-${b}`;
      counts.set(key, (counts.get(key) || 0) + 1);
    });
    return Array.from(counts.keys()).sort().map((k) => (counts.get(k) > 1 ? `${k}*${counts.get(k)}` : k)).join(' ');
  }
  function m209ParsePins(s) {
    const groups = String(s || '').trim().toUpperCase().split(/[\s,/]+/).filter(Boolean);
    if (groups.length !== 6) throw new Error('Give six pin groups (effective pins of each wheel, left to right; "-" for none).');
    return groups.map((g, i) => {
      const pins = new Array(M209_WHEELS[i].length).fill(false);
      if (g !== '-') for (const ch of g) {
        const x = M209_WHEELS[i].indexOf(ch);
        if (x < 0) throw new Error(`Wheel ${i + 1} has no letter ${ch} (its letters: ${M209_WHEELS[i]}).`);
        pins[x] = true;
      }
      return pins;
    });
  }
  function m209Run(text, k) {
    const pos = k.positions.slice();
    let out = '';
    for (const ch of text) {
      const eff = pos.map((p, i) => k.pins[i][(p + M209_GUIDE[i]) % M209_WHEELS[i].length]);
      let count = 0;
      for (const bar of k.bars) if (bar.some((w) => eff[w])) count++;
      for (let i = 0; i < 6; i++) pos[i] = (pos[i] + 1) % M209_WHEELS[i].length;
      out += ALPHABET[mod(count - 1 - letterNum(ch), 26)];
    }
    return out;
  }
  const groups5 = (s) => (s.match(/.{1,5}/g) || []).join(' ');
  stage('m209', {
    name: 'M-209', accepts: 'words', emits: 'text',
    fields: [
      F.area('pins', 'Effective pins, wheels 1-6 left to right, separated by spaces or / ("-" = none)', 'FGIKOPRSUVWYZ DFGKLMOTUY ADEFGIORTUVX ACFGHILMRSU BCDEFJKLPS EFGHIJLMNP'),
      F.text('lugs', 'Lug settings of the 27 bars (e.g. 0-4 0-5*4 0-6*6 1-0*5 1-2 ...)', '0-4 0-5*4 0-6*6 1-0*5 1-2 1-5*4 3-0*3 3-4 3-6 5-6'),
      F.text('positions', 'Starting letters of the six wheels', 'AAAAAA'),
    ],
    random: () => {
      const pins = M209_WHEELS.map((w) => w.split('').filter(() => Math.random() < 0.5).join('') || w[randInt(0, w.length - 1)]);
      const bars = Array.from({ length: 27 }, () => {
        const a = randInt(0, 5);
        if (Math.random() < 0.25) { let b; do { b = randInt(0, 5); } while (b === a); return [a, b]; }
        return [a];
      });
      return { pins: pins.join(' '), lugs: m209LugText(bars), positions: M209_WHEELS.map((w) => w[randInt(0, w.length - 1)]).join('') };
    },
    parse: (v) => {
      const pins = m209ParsePins(v.pins);
      const bars = m209ParseLugs(v.lugs);
      const p = onlyLetters(v.positions || 'AAAAAA');
      if (p.length !== 6) throw new Error('Give six starting letters, one per wheel.');
      const positions = p.split('').map((ch, i) => {
        const x = M209_WHEELS[i].indexOf(ch);
        if (x < 0) throw new Error(`Wheel ${i + 1} has no letter ${ch}.`);
        return x;
      });
      return { pins, bars, positions, pinText: pins.map((w, i) => w.map((on, j) => (on ? M209_WHEELS[i][j] : '')).join('') || '-').join(' '), lugText: m209LugText(bars) };
    },
    info: (k) => `pins=${k.pinText} lugs=${k.lugText} start=${k.positions.map((x, i) => M209_WHEELS[i][x]).join('')}`,
    enc: (s, k) => groups5(m209Run(s.replace(/ /g, 'Z'), k)),
    dec: (s, k) => m209Run(onlyLetters(s), k).replace(/Z/g, ' '),
    ctNorm: (s) => onlyLetters(s),
    ratio: 1.2,
  });

  const S = standalone;
  S('enigma_m4', { id: 'coll_enigma_m4', label: 'Enigma M4 (Naval)', types: ['enigma'], hint: 'The four-wheel Kriegsmarine Enigma: a thin reflector (B or C), a non-stepping Beta or Gamma wheel, three of rotors I-VIII (VI-VIII turn over at Z and M), ring settings and plugboard.' });
  S('sigaba', { id: 'coll_sigaba', label: 'SIGABA (ECM Mark II)', types: ['other-rotor'], hint: 'The US SIGABA: five cipher rotors stepped irregularly by five control and five index rotors, as simulated for the MysteryTwister C3 CSP-889 challenges (models CSP-889 and CSP-2900).' });
  S('m209', { id: 'coll_m209', label: 'Hagelin M-209', types: ['hagelin'], hint: 'The US Army M-209 (Hagelin C-38 family): six pinned key wheels (26, 25, 23, 21, 19, 17 letters) and a 27-bar lug drum give a shift for each letter, used Beaufort-style (C = shift - 1 - P), self-reciprocal. Spaces are sent as Z; output in 5-letter groups.', rtNorm: (p) => squash(p.replace(/Z/g, ' ')) });
  S('rc4', { id: 'coll_rc4_bytes', label: 'RC4 (bytes, hex)', types: ['modern-crypto'], hint: 'The RC4 stream cipher on the text\'s UTF-8 bytes, output in hex.' });
  S('xor', { id: 'coll_xor', label: 'Repeating-Key XOR', types: ['xor-cipher'], hint: 'The text\'s UTF-8 bytes XORed with a repeating key, output in hex or binary.' });
  S('md5_words', { id: 'coll_md5_words', label: 'MD5 per Word', types: ['hash', 'codebook'], hint: 'Every word replaced by the MD5 hash of its lower-case form. Decryption looks the hashes up among the corpus and dictionary words.' });
  S('aes_openssl', { id: 'coll_aes_openssl', label: 'AES-256-CBC (OpenSSL / CryptoJS passphrase)', types: ['modern-crypto'], hint: 'AES-256-CBC keyed from a passphrase and a random salt by OpenSSL\'s EVP_BytesToKey (MD5), output as Base64 "Salted__" data (starts U2FsdGVkX1), the format of `openssl enc -md md5 -a` and CryptoJS.AES.' });
  S('rsa_letters', { id: 'coll_rsa_letters', label: 'Textbook RSA (letter numbers)', types: ['modern-crypto'], hint: 'Each letter number m (A=1 ... Z=26) becomes m^e mod n with small primes and no padding, so equal letters give equal numbers.' });
  S('brainfuck', { id: 'coll_brainfuck', label: 'Brainfuck Program', types: ['esolang'], hint: 'The message as a Brainfuck program that prints it.' });

  L.collectionMachines = { m209Run, m209ParsePins, m209ParseLugs, md5, md5Hex, aesExpand, aesBlock, aesCbcEncrypt, aesCbcDecrypt, evpBytesToKey, rc4Stream, bfProgram, bfRun, m4Process, SBOX };
})(typeof window !== 'undefined' ? window : globalThis);
