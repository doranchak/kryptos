// ============================================================================
// Cipher types found in the misc-crypto-mysteries collection
// (github.com/doranchak/misc-crypto-mysteries) that this generator did not
// have yet: the codes, encodings, hand ciphers and multi-stage pipelines used
// by its solved entries, plus the types its unsolved attempts tested.
//
// Every mechanism is written once as a STAGE: a keyed text transform with its
// own form fields, random key, key parser, key-info formatter, enc() and dec().
// A stage is then registered either on its own (standalone()) or chained with
// other stages into a composite type (composite()), the way the collection's
// layered puzzles chain them ("Caesar, then Base64", "Quagmire II, reversed
// words, per-word columnar, Bacon in letter case", ...). Existing generator
// ciphers can be used as stages too (fromCipher()).
//
// Text kinds. A stage says what it accepts:
//   'letters'  A-Z only (the generator's usual plaintext)
//   'words'    A-Z and single spaces (the descriptor gets wordAware = true, so
//              the generator passes the plaintext with its word breaks)
//   'text'     any string (Base64, hex, Morse ... encode whatever they get)
//   'any'      a pure transposition: any string, same kind out as in
// and what it emits ('letters', 'words', 'text', or 'same' = the kind it got).
// In a composite, a letters-only, length-preserving stage that follows a
// 'words' or 'text' stage is applied to the letters in place (spaces, digits
// and punctuation stay where they are), which is how the collection's layered
// puzzles apply Caesar or Quagmire to text that already has word breaks.
//
// Descriptors get the usual CipherLib shape (see js/ciphers.js), plus:
//   wordAware            generator passes words (see js/generator.js)
//   normalizePlaintext   manual/visualizer input cleaner for the encrypt side
//   normalizeCiphertext  same for the decrypt side (digits, symbols, Morse ...)
//   lengthModel          rough ciphertext:plaintext ratio, a first guess only
//   collectionTypes      the type slugs of collection-cipher-types/index.html
//                        in misc-crypto-mysteries that the type represents
//   rtNorm(pt)           what a decryption gives back for plaintext pt (J->I in
//                        a 5x5 square, padding ...), used by the tests
//
// Machines and modern byte ciphers (Enigma M4, SIGABA, M-209, RC4, XOR, AES, RSA,
// MD5, Brainfuck) are in js/ciphers_collection_machines.js, which uses the
// stage framework exported here as CipherLib.collection.
//
// Tests: node scripts/test_ciphers_collection.js
// ============================================================================
(function (global) {
  'use strict';

  const L = global.CipherLib;
  const { CIPHERS, ALPHABET, mod, letterNum, numLetter, onlyLetters, randInt, randChoice, shuffled, keyedAlphabet26,
    pickDictionaryWord, pickDistinctLetterWord, keywordColumnRanks, orderFromRanks, columnarEncryptRaw,
    columnarDecryptRaw, buildHomophoneTables, ENGLISH_FREQ } = L;

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------
  const wordsOf = (s) => String(s == null ? '' : s).toUpperCase().replace(/[^A-Z]+/g, ' ').trim();
  const rawText = (s) => String(s == null ? '' : s).replace(/\r\n?/g, '\n').replace(/\n+$/, '');
  const trimText = (s) => String(s == null ? '' : s).replace(/\r\n?/g, '\n').trim();
  const squash = (s) => String(s == null ? '' : s).trim().replace(/\s+/g, ' ');
  const keepOnly = (allowed) => (s) => Array.from(String(s == null ? '' : s)).filter((ch) => allowed.has(ch)).join('');
  const jToI = (s) => s.replace(/J/g, 'I');

  function mulberry32(seed) {
    let s = seed >>> 0;
    return function () {
      s |= 0; s = (s + 0x6D2B79F5) | 0;
      let t = Math.imul(s ^ (s >>> 15), 1 | s);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function seedOf(str) {
    let h = 2166136261 >>> 0;
    for (const ch of String(str)) { h ^= ch.codePointAt(0); h = Math.imul(h, 16777619) >>> 0; }
    return h >>> 0;
  }
  const rngFor = (tag, key) => mulberry32(seedOf(tag + ':' + key));

  function toInt(v, name, min, max) {
    const s = String(v == null ? '' : v).trim();
    if (!/^-?\d+$/.test(s)) throw new Error(`${name} must be a whole number.`);
    const n = parseInt(s, 10);
    if (n < min || n > max) throw new Error(`${name} must be between ${min} and ${max}.`);
    return n;
  }
  function oneOf(v, name, options) {
    const s = String(v == null ? '' : v).trim().toLowerCase();
    if (!options.includes(s)) throw new Error(`${name} must be one of: ${options.join(', ')}.`);
    return s;
  }
  function needWord(v, name) {
    const w = onlyLetters(v);
    if (!w) throw new Error(`${name} must contain at least one letter.`);
    return w;
  }
  function digitsOf(v, name) {
    const d = String(v == null ? '' : v).replace(/[^0-9]/g, '');
    if (!d) throw new Error(`${name} must contain at least one digit.`);
    return d;
  }
  const randomWord = (a, b) => pickDictionaryWord(a, b);
  const randomLetters = (n) => Array.from({ length: n }, () => ALPHABET[randInt(0, 25)]).join('');

  const ENC = new TextEncoder();
  const DEC = new TextDecoder('utf-8');
  const utf8 = (s) => Array.from(ENC.encode(s));
  const fromUtf8 = (bytes) => DEC.decode(Uint8Array.from(bytes));

  // English-frequency random letter (filler letters for null ciphers).
  const FREQ_CUM = (() => {
    let acc = 0;
    return ALPHABET.split('').map((ch) => { acc += ENGLISH_FREQ[ch]; return [acc, ch]; });
  })();
  function englishLetter(rng) {
    const x = (rng || Math.random)() * FREQ_CUM[FREQ_CUM.length - 1][0];
    for (const [c, ch] of FREQ_CUM) if (x < c) return ch;
    return 'E';
  }

  // Permutations: permApply(a, p)[j] = a[p[j]]; permInvert undoes it.
  const permApply = (arr, perm) => perm.map((i) => arr[i]);
  function permInvert(arr, perm) {
    const out = new Array(perm.length);
    perm.forEach((i, j) => { out[i] = arr[j]; });
    return out;
  }
  // Letters placed into grid cells in `writeOrder`, then read in `readOrder`
  // (only cells that got a letter). Returns the permutation for m letters.
  function placementPerm(writeOrder, readOrder, m) {
    const pos = new Map();
    writeOrder.slice(0, m).forEach((cell, k) => pos.set(cell, k));
    return readOrder.filter((c) => pos.has(c)).map((c) => pos.get(c));
  }

  // Apply a letters-only, length-preserving function to the A-Z letters of a
  // longer text, leaving everything else in place.
  function onLettersInPlace(text, fn) {
    const chars = Array.from(text);
    const idx = [];
    let letters = '';
    chars.forEach((ch, i) => { if (ch >= 'A' && ch <= 'Z') { idx.push(i); letters += ch; } });
    const out = fn(letters);
    if (out.length !== letters.length) throw new Error('A letters-only step changed the number of letters.');
    idx.forEach((i, j) => { chars[i] = out[j]; });
    return chars.join('');
  }

  // ---------------------------------------------------------------------
  // Stage framework
  // ---------------------------------------------------------------------
  const STAGES = {};
  function stage(id, spec) {
    const s = Object.assign({ id, accepts: 'letters', emits: 'letters', lp: false, fields: [], ratio: 1 }, spec);
    if (!s.random) s.random = () => ({});
    if (!s.parse) s.parse = () => ({});
    if (!s.info) s.info = () => '';
    STAGES[id] = s;
    return s;
  }
  // An existing generator cipher (letters in, letters out) as a stage.
  function fromCipher(cipherId, name) {
    const d = CIPHERS[cipherId];
    if (!d) throw new Error('fromCipher: unknown cipher ' + cipherId);
    return {
      id: 'cipher:' + cipherId, name: name || d.label, accepts: 'letters', emits: 'letters', lp: true, ratio: 1,
      fields: d.fields,
      random: (o) => d.randomKey(o || {}).values,
      parse: (v) => d.keyFromValues(v),
      info: (k) => d.keyInfo(k),
      enc: (s, k) => d.encrypt(s, k),
      dec: (s, k) => d.decrypt(s, k),
    };
  }

  const KIND_IN = { letters: 'letters', words: 'words', text: 'text', any: 'letters' };
  const PT_NORM = { letters: onlyLetters, words: wordsOf, text: rawText };
  function defaultCtNorm(kind) { return kind === 'letters' ? onlyLetters : kind === 'words' ? wordsOf : trimText; }
  function outKind(s, kin) { return s.emits === 'same' ? kin : s.emits; }

  const ADDED = [];
  function finish(def, meta) {
    def.hint = meta.hint;
    def.collectionTypes = meta.types || [];
    def.collectionFolders = meta.folders || [];
    if (meta.rtNorm) def.rtNorm = meta.rtNorm;
    if (meta.sample) def.sample = meta.sample;
    if (CIPHERS[def.id]) throw new Error('Duplicate cipher id ' + def.id);
    CIPHERS[def.id] = def;
    ADDED.push(def.id);
    return def;
  }

  function standalone(stageId, meta) {
    const s = STAGES[stageId];
    const kin = KIND_IN[s.accepts];
    const kout = outKind(s, kin);
    const def = {
      id: meta.id,
      label: meta.label,
      fields: s.fields,
      randomKey(opts) { const values = s.random(opts || {}); return { key: s.parse(values), values }; },
      keyFromValues(values) { return s.parse(values || {}); },
      keyInfo(key) { return s.info(key); },
      encrypt(pt, key) { return s.enc(kin === 'letters' ? onlyLetters(pt) : pt, key); },
      decrypt(ct, key) { return s.dec(ct, key); },
      lengthModel: { ratio: s.ratio, offset: 0 },
      normalizeCiphertext: s.ctNorm || defaultCtNorm(kout),
      textKind: kin,
    };
    if (kin !== 'letters') { def.wordAware = true; def.normalizePlaintext = PT_NORM[kin]; }
    return finish(def, meta);
  }

  // Chain stages (ids or stage objects) into one cipher type.
  function composite(meta, stageList) {
    const st = stageList.map((x) => (typeof x === 'string' ? STAGES[x] : x));
    st.forEach((s, i) => { if (!s) throw new Error(`composite ${meta.id}: unknown stage #${i + 1}`); });
    // meta.start: the text kind the pipeline is fed when the first stage
    // accepts anything (e.g. 'words' so a later stage still sees word breaks).
    const kinds = [meta.start || KIND_IN[st[0].accepts]];
    const wrap = [];
    st.forEach((s, i) => {
      const kin = kinds[i];
      let w = false;
      if (s.accepts === 'letters' && kin !== 'letters') {
        if (!s.lp) throw new Error(`composite ${meta.id}: step ${i + 1} needs bare letters`);
        w = true;
      }
      if (s.accepts === 'words' && kin === 'text') throw new Error(`composite ${meta.id}: step ${i + 1} needs words`);
      wrap.push(w);
      kinds.push(w ? kin : outKind(s, kin));
    });
    const fields = [];
    st.forEach((s, i) => s.fields.forEach((f) => fields.push(Object.assign({}, f, {
      name: `s${i + 1}_${f.name}`,
      label: `Step ${i + 1} (${s.name}): ${f.label}`,
    }))));
    const split = (values) => st.map((s, i) => {
      const v = {};
      s.fields.forEach((f) => { v[f.name] = values[`s${i + 1}_${f.name}`]; });
      return v;
    });
    const run = (s, i, dir, text, key) => (wrap[i] ? onLettersInPlace(text, (t) => s[dir](t, key)) : s[dir](text, key));
    const def = {
      id: meta.id,
      label: meta.label,
      fields,
      randomKey(opts) {
        const values = {};
        st.forEach((s, i) => {
          const v = s.random(opts || {});
          Object.keys(v).forEach((name) => { values[`s${i + 1}_${name}`] = v[name]; });
        });
        return { key: def.keyFromValues(values), values };
      },
      keyFromValues(values) { return split(values || {}).map((v, i) => st[i].parse(v)); },
      keyInfo(keys) { return st.map((s, i) => `${s.name}[${s.info(keys[i])}]`).join(' -> '); },
      encrypt(pt, keys) {
        let t = kinds[0] === 'letters' ? onlyLetters(pt) : pt;
        st.forEach((s, i) => { t = run(s, i, 'enc', t, keys[i]); });
        return t;
      },
      decrypt(ct, keys) {
        let t = ct;
        for (let i = st.length - 1; i >= 0; i--) t = run(st[i], i, 'dec', t, keys[i]);
        return t;
      },
      lengthModel: { ratio: st.reduce((r, s) => r * (s.ratio || 1), 1), offset: 0 },
      // A transposition last in line moves spaces too, so its output is
      // taken as it stands (no trimming).
      normalizeCiphertext: st[st.length - 1].ctNorm
        || (st[st.length - 1].accepts === 'any' && kinds[kinds.length - 1] !== 'letters' ? rawText : defaultCtNorm(kinds[kinds.length - 1])),
      textKind: kinds[0],
      stages: st.map((s) => s.name),
    };
    if (kinds[0] !== 'letters') { def.wordAware = true; def.normalizePlaintext = PT_NORM[kinds[0]]; }
    return finish(def, meta);
  }

  // Common field descriptors
  const F = {
    keyword: (label) => ({ name: 'keyword', label: label || 'Keyword', type: 'text', placeholder: 'e.g. SHADOW' }),
    num: (name, label, min, max, ph) => ({ name, label, type: 'number', min, max, placeholder: ph == null ? '' : String(ph) }),
    text: (name, label, ph) => ({ name, label, type: 'text', placeholder: ph || '' }),
    area: (name, label, ph) => ({ name, label, type: 'textarea', rows: 3, placeholder: ph || '' }),
  };

  // Shift each letter of a letters-only string: f(i, letterIndex) -> new index.
  const mapLetters = (s, f) => { let out = ''; for (let i = 0; i < s.length; i++) out += numLetter(f(i, letterNum(s[i]))); return out; };

  // A table cipher: each letter -> one token, tokens joined by `sep`.
  function tokenTable(letters, tokens) {
    const enc = {}, dec = {};
    letters.split('').forEach((ch, i) => { enc[ch] = tokens[i]; dec[tokens[i]] = ch; });
    return { enc, dec };
  }

  // ======================================================================
  // MONOALPHABETIC SUBSTITUTION
  // ======================================================================
  stage('caesar', {
    name: 'Caesar', lp: true,
    fields: [F.num('shift', 'Shift (0-25, A->A+shift)', 0, 25, 3)],
    random: () => ({ shift: String(randInt(1, 25)) }),
    parse: (v) => ({ shift: toInt(v.shift, 'Shift', 0, 25) }),
    info: (k) => `shift=${k.shift}`,
    enc: (s, k) => mapLetters(s, (i, x) => x + k.shift),
    dec: (s, k) => mapLetters(s, (i, x) => x - k.shift),
  });
  // Caesar on the letters of any text (case kept; digits and symbols untouched).
  function caesarAny(s, sh) {
    return s.replace(/[A-Za-z]/g, (ch) => {
      const base = ch <= 'Z' ? 65 : 97;
      return String.fromCharCode(base + mod(ch.charCodeAt(0) - base + sh, 26));
    });
  }
  stage('caesar_text', {
    name: 'Caesar (letters only)', accepts: 'text', emits: 'same', lp: true,
    fields: [F.num('shift', 'Shift (0-25), applied to A-Z and a-z only', 0, 25, 3)],
    random: () => ({ shift: String(randInt(1, 25)) }),
    parse: (v) => ({ shift: toInt(v.shift, 'Shift', 0, 25) }),
    info: (k) => `shift=${k.shift} (letters only)`,
    enc: (s, k) => caesarAny(s, k.shift),
    dec: (s, k) => caesarAny(s, -k.shift),
  });
  stage('rot18', {
    name: 'ROT18', accepts: 'text', emits: 'same',
    info: () => 'ROT13 letters + ROT5 digits',
    enc: (s) => caesarAny(s, 13).replace(/[0-9]/g, (d) => String((+d + 5) % 10)),
    dec: (s) => caesarAny(s, 13).replace(/[0-9]/g, (d) => String((+d + 5) % 10)),
  });
  stage('atbash', {
    name: 'Atbash', lp: true,
    info: () => 'A<->Z',
    enc: (s) => mapLetters(s, (i, x) => 25 - x),
    dec: (s) => mapLetters(s, (i, x) => 25 - x),
  });
  const AFFINE_A = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
  stage('affine', {
    name: 'Affine', lp: true,
    fields: [F.num('a', 'Multiplier a (coprime with 26: 1,3,5,7,9,11,15,17,19,21,23,25)', 1, 25, 5), F.num('b', 'Shift b (0-25)', 0, 25, 8)],
    random: () => ({ a: String(randChoice(AFFINE_A.slice(1))), b: String(randInt(0, 25)) }),
    parse: (v) => {
      const a = toInt(v.a, 'Multiplier a', 1, 25);
      if (!AFFINE_A.includes(a)) throw new Error('Multiplier a must be coprime with 26.');
      return { a, b: toInt(v.b, 'Shift b', 0, 25), ainv: AFFINE_A.find((x) => (x * a) % 26 === 1) };
    },
    info: (k) => `a=${k.a} b=${k.b}`,
    enc: (s, k) => mapLetters(s, (i, x) => k.a * x + k.b),
    dec: (s, k) => mapLetters(s, (i, x) => k.ainv * (x - k.b)),
  });
  stage('keyword_sub', {
    name: 'Keyword Substitution', lp: true,
    fields: [F.keyword('Keyword (the cipher alphabet is the keyword, then the rest of A-Z)')],
    random: () => ({ keyword: randomWord(4, 10) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, alphabet: keyedAlphabet26(keyword) }; },
    info: (k) => `keyword=${k.keyword} alphabet=${k.alphabet}`,
    enc: (s, k) => s.split('').map((ch) => k.alphabet[letterNum(ch)]).join(''),
    dec: (s, k) => s.split('').map((ch) => numLetter(k.alphabet.indexOf(ch))).join(''),
  });
  const rot47 = (s) => s.replace(/[!-~]/g, (ch) => String.fromCharCode(33 + ((ch.charCodeAt(0) - 33 + 47) % 94)));
  stage('rot47', {
    name: 'ROT47', accepts: 'text', emits: 'text',
    info: () => 'ROT47 over ASCII 33-126',
    enc: rot47, dec: rot47,
    ctNorm: rawText,
  });

  // Pigpen, transcribed: grid cells as corner/box characters, dotted cells
  // with a trailing bullet. Layout A-I grid, J-R dotted grid, S-V X, W-Z dotted X.
  const PIG_SHAPES = (() => {
    const grid = ['⌟', '⊔', '⌞', '⊐', '□', '⊏', '⌝', '⊓', '⌜'];
    const x = ['∨', '>', '<', '∧'];
    return grid.concat(grid.map((g) => g + '•'), x, x.map((g) => g + '•'));
  })();
  stage('pigpen', {
    name: 'Pigpen', emits: 'text',
    fields: [F.keyword('Keyword for the letter layout (blank = standard A-Z layout)')],
    random: () => ({ keyword: Math.random() < 0.6 ? '' : randomWord(4, 9) }),
    parse: (v) => {
      const keyword = onlyLetters(v.keyword);
      const order = keyword ? keyedAlphabet26(keyword) : ALPHABET;
      return Object.assign({ keyword }, tokenTable(order, PIG_SHAPES));
    },
    info: (k) => (k.keyword ? `layout keyword=${k.keyword}` : 'standard layout'),
    enc: (s, k) => s.split('').map((ch) => k.enc[ch]).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((t) => k.dec[t] || '?').join(''),
    ctNorm: squash,
    ratio: 2.4,
  });

  // Home-made symbol alphabet, transcribed as Unicode glyph tokens (1-3
  // characters each, space separated, word breaks dropped).
  const GLYPH_POOL = Array.from('☉☽☿♀♁♂♃♄♅♆♇⚳⚴⚵⚶⚷⚸△▽◇○●■◆◊‡¶※⁂⌘⌖⍟⍣⍤⍥⍨⍩⏃⏄⏅⏚⏛ⵀⵁⵂⵃⵄⵅⵆⵇⵈⵉⵊⵋⵌⵍⵎⵏⵐⵑ◐◑◒◓◔◕◖◗⌂⌑⌓⌔⌕⌗⌬⍉⍊⍋⍌⍍⍎⍏⍐⍑⍒⍓⍔⍕⍖⍗⍘⍙⍚');
  const LOOKALIKE = {
    A: 'Δ∀Λ4ᎪȺ₳', B: 'ß₿ᏰϐɃ8Ɓ', C: '¢ϾⲤᏟ₵©☾', D: '₫ÐᗪᎠƉ∂', E: '€ΞεɆᏋ3⳨', F: '₣ƑϝҒꟻ',
    G: 'Ꮹ₲ǤƓ6⅁', H: 'ĦⱧҢ♓ӈ#', I: '1¡Ɨǀӏ⌶', J: 'ɉʝЈ⅃ȷ', K: '₭ҜᏦƘК', L: 'ⱠŁ£ℓ˪Ꮮ',
    M: '₥ϺⲘ♏Ɱℳ', N: '₦ƝИℵꞐŊ', O: 'ØꚚ⊕◯Θ0', P: 'ꝔƤ₱℗Ᵽþ', Q: 'ҨꝖℚǪ9', R: 'Ɽ®ЯᎡʁ℟',
    S: '§$ƧᎦ5ʂ', T: '₮☨Ŧ†⊤Ͳ', U: 'ЦꙊ∪Ʉµ', V: 'ѴⱱᏙ√⋎', W: 'ЩШ₩ᏔωѠ', X: 'Ж×✕Ӿⵝχ',
    Y: 'Ɏ¥ҰᎩψϒ', Z: '乙ƵꙂʐȤ2',
  };
  function glyphTable(style, seed) {
    const rng = rngFor('GLYPH:' + style, seed);
    const tokens = [];
    if (style === 'lookalike') {
      for (const ch of ALPHABET) {
        const pool = Array.from(LOOKALIKE[ch]);
        const a = pool[Math.floor(rng() * pool.length)];
        const r = rng();
        if (r < 0.4) tokens.push(a);
        else {
          const b = pool[Math.floor(rng() * pool.length)];
          tokens.push(r < 0.7 ? a + b : a + '_' + b);
        }
      }
    } else {
      const used = new Set();
      const pool = shuffled(GLYPH_POOL, rng);
      let p = 0;
      for (let i = 0; i < 26; i++) {
        let t;
        do {
          t = rng() < 0.6 ? pool[p++ % pool.length] : pool[Math.floor(rng() * pool.length)] + pool[Math.floor(rng() * pool.length)];
        } while (used.has(t));
        used.add(t);
        tokens.push(t);
      }
    }
    return tokens;
  }
  function parseGlyphTableText(text) {
    const tokens = new Array(26).fill(null);
    for (const part of String(text).trim().split(/\s+/)) {
      const m = /^([A-Za-z])=(\S+)$/.exec(part);
      if (!m) throw new Error(`Custom table entries look like A=tok (got "${part}").`);
      tokens[letterNum(m[1].toUpperCase())] = m[2];
    }
    if (tokens.some((t) => !t)) throw new Error('A custom table needs a token for every letter A-Z.');
    if (new Set(tokens).size !== 26) throw new Error('Custom table tokens must all differ.');
    return tokens;
  }
  stage('glyph_tokens', {
    name: 'Symbol Alphabet', emits: 'text',
    fields: [
      F.text('style', 'Style: symbols (random glyphs) or lookalike (glyphs that resemble the letter)', 'lookalike'),
      F.keyword('Seed word (picks the glyphs)'),
      F.area('table', 'Custom table instead (optional): A=tok B=tok ... Z=tok', 'A=Δ_4 B=₿₿ ...'),
    ],
    random: () => ({ style: randChoice(['symbols', 'lookalike']), keyword: randomWord(4, 9), table: '' }),
    parse: (v) => {
      if (String(v.table || '').trim()) {
        const tokens = parseGlyphTableText(v.table);
        return Object.assign({ style: 'custom', keyword: '' }, tokenTable(ALPHABET, tokens));
      }
      const style = oneOf(v.style || 'symbols', 'Style', ['symbols', 'lookalike']);
      const keyword = needWord(v.keyword, 'Seed word');
      return Object.assign({ style, keyword }, tokenTable(ALPHABET, glyphTable(style, keyword)));
    },
    info: (k) => (k.style === 'custom' ? 'custom table ' + ALPHABET.split('').map((ch) => `${ch}=${k.enc[ch]}`).join(' ') : `style=${k.style} seed=${k.keyword}`),
    enc: (s, k) => s.split('').map((ch) => k.enc[ch]).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((t) => k.dec[t] || '?').join(''),
    ctNorm: squash,
    ratio: 2.5,
  });

  // Home-made symbol alphabet with TWO glyphs per letter (a homophonic cipher
  // with exactly two homophones each). Modelled on the r/codes 1yvt8kq
  // videogame "constellation" code, whose maker says each letter has 2
  // variations so repeated letters look different. Repeats of a letter take
  // variant 1, 2, 1, 2 ... in turn, or a seeded random choice.
  function twoVariantTable(style, seed) {
    const rng = rngFor('GLYPH2:' + style, seed);
    const used = new Set();
    const pairs = [];
    for (let i = 0; i < 26; i++) {
      const pair = [];
      for (let v = 0; v < 2; v++) {
        let t, tries = 0;
        do {
          if (style === 'lookalike') {
            const pool = Array.from(LOOKALIKE[ALPHABET[i]]);
            t = pool[Math.floor(rng() * pool.length)];
            if (tries > 4 || rng() < 0.35) t += pool[Math.floor(rng() * pool.length)];
          } else {
            t = GLYPH_POOL[Math.floor(rng() * GLYPH_POOL.length)];
            if (tries > 4 || rng() < 0.5) t += GLYPH_POOL[Math.floor(rng() * GLYPH_POOL.length)];
          }
          tries++;
        } while (used.has(t));
        used.add(t);
        pair.push(t);
      }
      pairs.push(pair);
    }
    return pairs;
  }
  function parseTwoVariantText(text) {
    const pairs = new Array(26).fill(null);
    for (const part of String(text).trim().split(/\s+/)) {
      const m = /^([A-Za-z])=([^\s/]+)\/([^\s/]+)$/.exec(part);
      if (!m) throw new Error(`Custom table entries look like A=tok1/tok2 (got "${part}").`);
      pairs[letterNum(m[1].toUpperCase())] = [m[2], m[3]];
    }
    if (pairs.some((p) => !p)) throw new Error('A custom table needs two tokens for every letter A-Z.');
    if (new Set(pairs.flat()).size !== 52) throw new Error('Custom table tokens must all differ (52 tokens).');
    return pairs;
  }
  stage('glyph_two_variants', {
    name: 'Two-Variant Symbol Alphabet', emits: 'text',
    fields: [
      F.text('style', 'Style: symbols (random glyphs) or lookalike (glyphs that resemble the letter)', 'symbols'),
      F.keyword('Seed word (picks the glyphs)'),
      F.text('choice', 'Variant choice: alternate (1st, 2nd, 1st ... for each letter) or random', 'alternate'),
      F.area('table', 'Custom table instead (optional): A=tok1/tok2 B=tok1/tok2 ... Z=tok1/tok2', 'A=Δ/∀ B=ß/₿ ...'),
    ],
    random: () => ({ style: randChoice(['symbols', 'lookalike']), keyword: randomWord(4, 9), choice: randChoice(['alternate', 'random']), table: '' }),
    parse: (v) => {
      const choice = oneOf(v.choice || 'alternate', 'Variant choice', ['alternate', 'random']);
      let style, keyword, pairs;
      if (String(v.table || '').trim()) {
        style = 'custom'; keyword = ''; pairs = parseTwoVariantText(v.table);
      } else {
        style = oneOf(v.style || 'symbols', 'Style', ['symbols', 'lookalike']);
        keyword = needWord(v.keyword, 'Seed word');
        pairs = twoVariantTable(style, keyword);
      }
      const dec = {};
      pairs.forEach((p, i) => { dec[p[0]] = ALPHABET[i]; dec[p[1]] = ALPHABET[i]; });
      return { style, keyword, choice, pairs, dec };
    },
    info: (k) => (k.style === 'custom' ? 'custom table ' : `style=${k.style} seed=${k.keyword} `)
      + `(${k.choice} variants) ` + ALPHABET.split('').map((ch, i) => `${ch}=${k.pairs[i][0]}/${k.pairs[i][1]}`).join(' '),
    enc: (s, k) => {
      const used = {};
      const rng = rngFor('GLYPH2-CHOICE', (k.keyword || 'custom') + ':' + s);
      return s.split('').map((ch) => {
        const n = used[ch] = (used[ch] || 0) + 1;
        const which = k.choice === 'random' ? (rng() < 0.5 ? 0 : 1) : (n - 1) % 2;
        return k.pairs[letterNum(ch)][which];
      }).join(' ');
    },
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((t) => k.dec[t] || '?').join(''),
    ctNorm: squash,
    ratio: 3,
  });

  // Hand-drawn symbol alphabet with a frequency-scaled number of homophones
  // per letter, each homophone a letter-like base shape plus a decoration
  // (dot above, circumflex, underline, diaeresis or none). Modelled on the
  // r/Decoders 1yt4yln "Christmas present" safe riddle (u/YourOn1yFriend),
  // whose 133 glyphs of 61 kinds give E as Δ î g A ɦ u â and O as d m̲ e ŧ ȯ;
  // the base shape is often a different letter (ċ = D, m̲ = O). E gets 6
  // homophones, T A O 4, I N S H R 3, D L C U M W F 2, the rest 1 (57 glyphs).
  const MARKED_BASES = Array.from('abcdefghiklmnorstuvwxyzAJSVΔΛ∂ħŧξπηρбʒɣʔɦ∞+=|39');
  const MARKS = ['', '\u0307', '\u0302', '\u0332', '\u0308'];
  const MARKED_COUNTS = (() => {
    const order = ALPHABET.split('').sort((a, b) => ENGLISH_FREQ[b] - ENGLISH_FREQ[a]);
    const n = {};
    order.forEach((ch, r) => { n[ch] = r === 0 ? 6 : r < 4 ? 4 : r < 9 ? 3 : r < 16 ? 2 : 1; });
    return n;
  })();
  function markedHomophoneTable(seed) {
    const rng = rngFor('GLYPHMARK', seed);
    const used = new Set();
    return ALPHABET.split('').map((ch) => {
      const own = ch.toLowerCase();
      const list = [];
      for (let v = 0; v < MARKED_COUNTS[ch]; v++) {
        let t;
        do {
          const base = rng() < 0.3 ? own : MARKED_BASES[Math.floor(rng() * MARKED_BASES.length)];
          t = base + MARKS[Math.floor(rng() * MARKS.length)];
        } while (used.has(t));
        used.add(t);
        list.push(t);
      }
      return list;
    });
  }
  function parseMarkedTableText(text) {
    const lists = new Array(26).fill(null);
    for (const part of String(text).trim().split(/\s+/)) {
      const m = /^([A-Za-z])=(\S+)$/.exec(part);
      if (!m) throw new Error(`Custom table entries look like A=tok1/tok2/... (got "${part}").`);
      const toks = m[2].split('/');
      if (toks.some((t) => !t)) throw new Error(`Empty token in "${part}".`);
      lists[letterNum(m[1].toUpperCase())] = toks;
    }
    if (lists.some((p) => !p)) throw new Error('A custom table needs at least one token for every letter A-Z.');
    const all = lists.flat();
    if (new Set(all).size !== all.length) throw new Error('Custom table tokens must all differ.');
    return lists;
  }
  stage('glyph_marked_homophones', {
    name: 'Decorated-Glyph Homophonic Alphabet', emits: 'text',
    fields: [
      F.keyword('Seed word (picks the glyphs)'),
      F.text('choice', 'Homophone choice: random or cycle (1st, 2nd, 3rd ... for each letter)', 'random'),
      F.area('table', 'Custom table instead (optional): A=tok1/tok2/... B=tok ... Z=tok (any number of tokens per letter)', 'E=Δ/î/g/A/ɦ/u O=d/m̲/e/ŧ/ȯ ...'),
    ],
    random: () => ({ keyword: randomWord(4, 9), choice: randChoice(['random', 'cycle']), table: '' }),
    parse: (v) => {
      const choice = oneOf(v.choice || 'random', 'Homophone choice', ['random', 'cycle']);
      let keyword, lists;
      if (String(v.table || '').trim()) { keyword = ''; lists = parseMarkedTableText(v.table); }
      else { keyword = needWord(v.keyword, 'Seed word'); lists = markedHomophoneTable(keyword); }
      const dec = {};
      lists.forEach((p, i) => p.forEach((t) => { dec[t] = ALPHABET[i]; }));
      return { keyword, choice, lists, dec };
    },
    info: (k) => (k.keyword ? `seed=${k.keyword} ` : 'custom table ') + `(${k.choice} homophones) `
      + ALPHABET.split('').map((ch, i) => `${ch}=${k.lists[i].join('/')}`).join(' '),
    enc: (s, k) => {
      const used = {};
      const rng = rngFor('GLYPHMARK-CHOICE', (k.keyword || 'custom') + ':' + s);
      return s.split('').map((ch) => {
        const list = k.lists[letterNum(ch)];
        const n = used[ch] = (used[ch] || 0) + 1;
        return list[k.choice === 'cycle' ? (n - 1) % list.length : Math.floor(rng() * list.length)];
      }).join(' ');
    },
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((t) => k.dec[t] || '?').join(''),
    ctNorm: squash,
    ratio: 2.5,
  });

  // Letters turned 180 degrees (look-alike Unicode), text read backwards.
  const ROT180 = tokenTable(ALPHABET, Array.from('∀ᗺƆᗡƎℲ⅁HIſ⋊˥WNOԀΌᴚS⊥∩ΛMX⅄Z'));
  stage('upside_down', {
    name: 'Upside-Down Letters', emits: 'text',
    info: () => 'rotated 180 degrees',
    enc: (s) => Array.from(s).reverse().map((ch) => ROT180.enc[ch]).join(''),
    dec: (s) => Array.from(s).filter((ch) => ROT180.dec[ch]).reverse().map((ch) => ROT180.dec[ch]).join(''),
    ctNorm: keepOnly(new Set(Object.keys(ROT180.dec))),
  });

  // Plaintext written letter for letter in another script.
  const SCRIPTS = {
    greek: Array.from('αβςδεφγηιϳκλμνοπθρστυϝωχψζ'),
    cyrillic: Array.from('абцдефгхийклмнопярстувшжыз'),
    runic: Array.from('ᚨᛒᚳᛞᛖᚠᚷᚺᛁᛃᚲᛚᛗᚾᛟᛈᛩᚱᛊᛏᚢᚡᚹᛪᛦᛉ'),
  };
  const SCRIPT_TABLES = {};
  Object.keys(SCRIPTS).forEach((n) => { SCRIPT_TABLES[n] = tokenTable(ALPHABET, SCRIPTS[n]); });
  stage('script', {
    name: 'Script Transliteration', accepts: 'words', emits: 'text',
    fields: [F.text('script', 'Script: greek, cyrillic or runic', 'greek')],
    random: () => ({ script: randChoice(Object.keys(SCRIPTS)) }),
    parse: (v) => ({ script: oneOf(v.script, 'Script', Object.keys(SCRIPTS)) }),
    info: (k) => `script=${k.script}`,
    enc: (s, k) => Array.from(s).map((ch) => (ch === ' ' ? ' ' : SCRIPT_TABLES[k.script].enc[ch])).join(''),
    dec: (s, k) => squash(Array.from(s).map((ch) => (ch === ' ' ? ' ' : SCRIPT_TABLES[k.script].dec[ch] || '')).join('')),
    ctNorm: squash,
  });
  // Wingdings (the font): the character typed is shown as this symbol.
  const WINGDINGS = tokenTable(ALPHABET, Array.from('✌👌👍👎☜☞☝☟✋☺😐☹💣☠⚐🏱✈☼💧❄🕆✞🕈✠✡☪'));
  stage('wingdings', {
    name: 'Wingdings', accepts: 'words', emits: 'text',
    info: () => 'Wingdings capitals',
    enc: (s) => Array.from(s).map((ch) => (ch === ' ' ? ' ' : WINGDINGS.enc[ch])).join(''),
    dec: (s) => squash(Array.from(s).map((ch) => (ch === ' ' ? ' ' : WINGDINGS.dec[ch] || '')).join('')),
    ctNorm: squash,
  });

  // Fancy-text "fonts" (as copy-paste fancy-text generators make them): each
  // letter swapped for a look-alike Unicode character -- Yi syllables,
  // mathematical bold / script / fraktur / double-struck, circled, fullwidth,
  // small capitals. Optional zalgo: every letter also carries a fixed stack of
  // combining marks (the same letter always gets the same marks), which
  // decoding strips. From misc-crypto-mysteries wharks-2209-hex-dump (title
  // "ꅐꁝꋬꋪꀘꇙ 2209" = WHARKS 2209 in nautc's "Fancy style 28").
  const cpRun = (start) => Array.from({ length: 26 }, (_, i) => String.fromCodePoint(start + i));
  const FANCY = {
    yi: Array.from('ꋬꃳꉔ꒯ꏂꊰꍌꁝ꒐꒻ꀘ꒒ꂵꋊꄲꉣꆰꋪꇙ꓄꒤꒦ꅐꉧꌦꁴ'),
    yi_alt: Array.from('ꍏꌃꉓꀸꍟꎇꁅꃅꀤꀭꀘ꒒ꂵꈤꂦꉣꆰꋪꌗ꓄ꀎꃴꅏꊼꌩꁴ'),
    bold: cpRun(0x1D400),
    bold_script: cpRun(0x1D4D0),
    bold_fraktur: cpRun(0x1D56C),
    double_struck: Array.from('𝔸𝔹ℂ𝔻𝔼𝔽𝔾ℍ𝕀𝕁𝕂𝕃𝕄ℕ𝕆ℙℚℝ𝕊𝕋𝕌𝕍𝕎𝕏𝕐ℤ'),
    circled: cpRun(0x24B6),
    fullwidth: cpRun(0xFF21),
    small_caps: Array.from('ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘǫʀꜱᴛᴜᴠᴡxʏᴢ'),
  };
  const FANCY_DEC = {};
  Object.values(FANCY).forEach((arr) => arr.forEach((ch, i) => { FANCY_DEC[ch] = ALPHABET[i]; }));
  // Decoding also reads the small-letter forms these generators offer.
  [0x1D41A, 0x1D4EA, 0x1D586, 0x1D552, 0x24D0, 0xFF41].forEach((start) => cpRun(start).forEach((ch, i) => { FANCY_DEC[ch] = ALPHABET[i]; }));
  const isCombiningMark = (cp) => (cp >= 0x300 && cp <= 0x36F) || (cp >= 0x1AB0 && cp <= 0x1AFF) || (cp >= 0x1DC0 && cp <= 0x1DFF)
    || (cp >= 0x20D0 && cp <= 0x20FF) || (cp >= 0xFE20 && cp <= 0xFE2F) || (cp >= 0xFE00 && cp <= 0xFE0F);
  function zalgoMarks(letterIdx, n) {
    let h = (Math.imul(letterIdx + 1, 2654435761) ^ Math.imul(n + 7, 40503)) >>> 0;
    let out = '';
    for (let k = 0; k < n; k++) {
      h = (h ^ (h << 13)) >>> 0; h = (h ^ (h >>> 17)) >>> 0; h = (h ^ (h << 5)) >>> 0;
      out += String.fromCharCode(0x300 + (h % 0x70));
    }
    return out;
  }
  stage('fancy_font', {
    name: 'Fancy-Text Font', accepts: 'words', emits: 'text',
    fields: [
      F.text('style', 'Style: yi, yi_alt, bold, bold_script, bold_fraktur, double_struck, circled, fullwidth or small_caps', 'yi'),
      F.num('zalgo', 'Zalgo: combining marks added to every letter (0 = none)', 0, 40, 0),
    ],
    random: () => ({ style: randChoice(Object.keys(FANCY)), zalgo: Math.random() < 0.7 ? 0 : randInt(3, 15) }),
    parse: (v) => ({
      style: oneOf(v.style || 'yi', 'Style', Object.keys(FANCY)),
      zalgo: toInt(v.zalgo == null || v.zalgo === '' ? '0' : v.zalgo, 'Zalgo marks', 0, 40),
    }),
    info: (k) => `style=${k.style}` + (k.zalgo ? `, zalgo ${k.zalgo} marks per letter` : ''),
    enc: (s, k) => Array.from(s).map((ch) => (ch === ' ' ? ' '
      : FANCY[k.style][letterNum(ch)] + (k.zalgo ? zalgoMarks(letterNum(ch), k.zalgo) : ''))).join(''),
    // Each base character with the marks after it: a fancy glyph is looked up
    // as it stands (small-caps Q ǫ decomposes to o + ogonek under NFD); only
    // otherwise is the cluster NFD-split, because Reddit and others compose a
    // letter with its first mark (n + U+0331 -> ṉ).
    dec: (s) => {
      const out = [];
      let base = null, marks = '';
      const flush = () => {
        if (base === null) return;
        let ch = FANCY_DEC[base];
        if (ch === undefined) {
          const b = Array.from((base + marks).normalize('NFD'))[0];
          ch = FANCY_DEC[b] || (/[A-Za-z]/.test(b) ? b.toUpperCase() : '');
        }
        out.push(ch);
        base = null; marks = '';
      };
      for (const c of String(s)) {
        if (isCombiningMark(c.codePointAt(0))) { if (base !== null) marks += c; continue; }
        flush();
        if (c === ' ') out.push(' '); else base = c;
      }
      flush();
      return squash(out.join(''));
    },
    ctNorm: squash,
  });

  // Homophonic with cyclic homophone choice (Zodiac Z408/Z340 style): each
  // letter's homophones are used in turn instead of at random.
  stage('homophonic_cyclic', {
    name: 'Cyclic Homophonic', emits: 'text',
    fields: [F.keyword('Keyword (seeds the 00-99 code table)')],
    random: () => ({ keyword: randomWord(5, 9) }),
    parse: (v) => {
      const keyword = needWord(v.keyword, 'Keyword');
      return Object.assign({ keyword }, buildHomophoneTables(keyword));
    },
    info: (k) => `keyword=${k.keyword} (homophones in rotation)`,
    enc: (s, k) => {
      const used = {};
      return s.split('').map((ch) => {
        const list = k.letterToCodes[ch];
        const n = used[ch] = (used[ch] || 0) + 1;
        return String(list[(n - 1) % list.length]).padStart(2, '0');
      }).join('');
    },
    dec: (s, k) => {
      const d = s.replace(/[^0-9]/g, '');
      let out = '';
      for (let i = 0; i + 1 < d.length; i += 2) out += k.codeToLetter[parseInt(d.substr(i, 2), 10)] || '?';
      return out;
    },
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 2,
  });

  // Nomenclator: 3-figure codes for the letters and for the 150 commonest words.
  const NOMEN_WORDS = () => (global.CIPHERGEN_DICTIONARY_TOP80 || []).filter((w) => w.length >= 2).slice(0, 150);
  const nomenCache = new Map();
  function nomenTable(keyword) {
    if (nomenCache.has(keyword)) return nomenCache.get(keyword);
    const rng = rngFor('NOMEN', keyword);
    const codes = shuffled(Array.from({ length: 900 }, (_, i) => 100 + i), rng);
    const units = ALPHABET.split('').concat(NOMEN_WORDS());
    const enc = {}, dec = {};
    units.forEach((u, i) => { enc[u] = String(codes[i]); dec[codes[i]] = u; });
    const t = { enc, dec };
    nomenCache.set(keyword, t);
    return t;
  }
  stage('nomenclator', {
    name: 'Nomenclator', accepts: 'words', emits: 'text',
    fields: [F.keyword('Keyword (seeds the code table)')],
    random: () => ({ keyword: randomWord(5, 9) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, t: nomenTable(keyword) }; },
    info: (k) => `keyword=${k.keyword} (26 letter codes + 150 word codes, 100-999)`,
    enc: (s, k) => s.split(' ').filter(Boolean).map((w) => (w.length > 1 && k.t.enc[w] ? k.t.enc[w] : w.split('').map((ch) => k.t.enc[ch]).join(' '))).join(' '),
    dec: (s, k) => squash(squash(s).split(' ').map((c) => { const u = k.t.dec[c]; return !u ? '?' : u.length > 1 ? ` ${u} ` : u; }).join('')),
    ctNorm: squash,
    ratio: 2.6,
  });

  // Syllable / digraph substitution: common trigrams and digraphs get their own
  // 2-digit code (longest match first), other letters their own.
  const SYLLABLES = ['THE', 'AND', 'ING', 'ION', 'ENT', 'HER', 'FOR', 'TIO', 'ATI', 'ERE',
    'TH', 'HE', 'IN', 'ER', 'AN', 'RE', 'ON', 'AT', 'EN', 'ND', 'TI', 'ES', 'OR', 'TE', 'OF', 'ED', 'IS', 'IT', 'AL', 'AR',
    'ST', 'TO', 'NT', 'NG', 'SE', 'HA', 'AS', 'OU', 'IO', 'LE', 'VE', 'CO', 'ME', 'DE', 'HI', 'RI', 'RO', 'IC', 'NE', 'EA'];
  function syllableTable(keyword) {
    const rng = rngFor('SYLL', keyword);
    const codes = shuffled(Array.from({ length: 90 }, (_, i) => 10 + i), rng);
    const units = SYLLABLES.concat(ALPHABET.split(''));
    const enc = {}, dec = {};
    units.forEach((u, i) => { enc[u] = String(codes[i]); dec[codes[i]] = u; });
    return { enc, dec };
  }
  stage('syllabary', {
    name: 'Syllable Substitution', emits: 'text',
    fields: [F.keyword('Keyword (seeds the code table)')],
    random: () => ({ keyword: randomWord(5, 9) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, t: syllableTable(keyword) }; },
    info: (k) => `keyword=${k.keyword} (10 trigrams, 40 digraphs, 26 letters -> 10-99)`,
    enc: (s, k) => {
      let out = '';
      for (let i = 0; i < s.length;) {
        const u = [3, 2, 1].map((n) => s.substr(i, n)).find((x) => k.t.enc[x]);
        out += k.t.enc[u];
        i += u.length;
      }
      return out;
    },
    dec: (s, k) => {
      const d = s.replace(/[^0-9]/g, '');
      let out = '';
      for (let i = 0; i + 1 < d.length; i += 2) out += k.t.dec[parseInt(d.substr(i, 2), 10)] || '?';
      return out;
    },
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 1.5,
  });

  // Vowel cipher: letter = (keyword letter standing for a vowel) + (1-based
  // count from that vowel): with keyword VOWEL, V=A O=E W=I E=O L=U, so H = O4.
  const VOWELS = 'AEIOU';
  stage('vowel_cipher', {
    name: 'Vowel Cipher', emits: 'text',
    fields: [F.keyword('Keyword of 5 different letters standing for A, E, I, O, U')],
    random: () => ({ keyword: pickDistinctLetterWord(5, 5) }),
    parse: (v) => {
      const keyword = onlyLetters(v.keyword);
      if (keyword.length !== 5 || new Set(keyword).size !== 5) throw new Error('Keyword must have exactly 5 different letters.');
      return { keyword };
    },
    info: (k) => `keyword=${k.keyword}`,
    enc: (s, k) => s.split('').map((ch) => {
      let v = 0;
      for (let j = 0; j < 5; j++) if (VOWELS[j] <= ch) v = j;
      return k.keyword[v] + String(letterNum(ch) - letterNum(VOWELS[v]) + 1);
    }).join(''),
    dec: (s, k) => {
      const out = [];
      const re = /([A-Z])(\d)/g;
      let m;
      while ((m = re.exec(s))) {
        const v = k.keyword.indexOf(m[1]);
        out.push(v < 0 ? '?' : numLetter(letterNum(VOWELS[v]) + parseInt(m[2], 10) - 1));
      }
      return out.join('');
    },
    ctNorm: (s) => s.toUpperCase().replace(/[^A-Z0-9]/g, ''),
    ratio: 2,
  });

  // Each letter's Unicode code point moved by a fixed amount (A+1000 lands in Cyrillic).
  const CP_SHIFTS = [1000, 1264, 4239, 4959, 19903, 44000];
  stage('codepoint_shift', {
    name: 'Code-Point Shift', accepts: 'words', emits: 'text',
    fields: [F.num('shift', 'Code-point shift (100-55000; e.g. 1000 gives Cyrillic, 19903 CJK)', 100, 55000, 1000)],
    random: () => ({ shift: String(randChoice(CP_SHIFTS)) }),
    parse: (v) => {
      const shift = toInt(v.shift, 'Code-point shift', 100, 55000);
      if (90 + shift >= 0xD800 && 65 + shift <= 0xDFFF) throw new Error('That shift lands in the surrogate range; pick another.');
      return { shift };
    },
    info: (k) => `code point +${k.shift}`,
    enc: (s, k) => Array.from(s).map((ch) => (ch === ' ' ? ' ' : String.fromCodePoint(ch.codePointAt(0) + k.shift))).join(''),
    dec: (s, k) => squash(Array.from(s).map((ch) => {
      if (/\s/.test(ch)) return ' ';
      const c = ch.codePointAt(0) - k.shift;
      return c >= 65 && c <= 90 ? String.fromCharCode(c) : '?';
    }).join('')),
    ctNorm: squash,
  });

  // ======================================================================
  // LETTER <-> NUMBER CODES
  // ======================================================================
  // Two versions: 'a1z26' offers all five layouts; 'a1z26_wb' leaves out
  // 'run', for pipelines whose later decryption needs the word breaks back.
  // 'zero' writes a 0 between words (20 8 5 0 3 1 20 = THE CAT), as in
  // r/ciphers 1yup5mr "Difficult puzzle" (u/Yellow-beecopy3301, 2026-12-27).
  const A1Z26_FORMATS = ['dash', 'space', 'pairs', 'run', 'zero'];
  const a1z26Stage = (id, formats) => stage(id, {
    name: 'A1Z26', accepts: 'words', emits: 'text',
    fields: [
      F.text('alphabet', 'Numbered alphabet: blank = A-Z, a keyword (keyword then rest), or all 26 letters', ''),
      F.num('start', 'Number of the first alphabet letter (usually 1)', 0, 73, 1),
      F.text('format', formats.includes('run')
        ? 'Format: dash (8-5-12 12-15), space (8 5 12 / 12 15), pairs (080512 1215), run (no word breaks), zero (8 5 12 0 12 15)'
        : 'Format: dash (8-5-12 12-15), space (8 5 12 / 12 15), pairs (080512 1215), zero (8 5 12 0 12 15)', 'dash'),
    ],
    random: () => {
      const keyed = Math.random() < 0.3;
      const format = randChoice(formats);
      const start = Math.random() < 0.75 ? 1 : randInt(format === 'zero' ? 1 : 0, 30);
      return { alphabet: keyed ? randomWord(4, 9) : '', start: String(start), format };
    },
    parse: (v) => {
      const a = onlyLetters(v.alphabet);
      const alphabet = a.length === 26 && new Set(a).size === 26 ? a : keyedAlphabet26(a);
      const start = toInt(v.start == null || v.start === '' ? '1' : v.start, 'First number', 0, 73);
      const format = oneOf(v.format || 'dash', 'Format', formats);
      if ((format === 'pairs' || format === 'run') && start + 25 > 99) throw new Error('pairs/run formats need numbers below 100 (first number at most 74).');
      if (format === 'zero' && start === 0) throw new Error('zero format uses 0 as the word break, so the first number must be at least 1.');
      return { alphabet, keyword: a, start, format };
    },
    info: (k) => `${k.alphabet === ALPHABET ? 'A-Z' : 'alphabet=' + k.alphabet} first=${k.start} format=${k.format}`,
    enc: (s, k) => {
      const num = (ch) => k.alphabet.indexOf(ch) + k.start;
      const words = s.split(' ').filter(Boolean);
      if (k.format === 'dash') return words.map((w) => w.split('').map(num).join('-')).join(' ');
      if (k.format === 'space') return words.map((w) => w.split('').map(num).join(' ')).join(' / ');
      if (k.format === 'zero') return words.map((w) => w.split('').map(num).join(' ')).join(' 0 ');
      const pairs = (w) => w.split('').map((ch) => String(num(ch)).padStart(2, '0')).join('');
      return k.format === 'pairs' ? words.map(pairs).join(' ') : words.map(pairs).join('');
    },
    dec: (s, k) => {
      const let_ = (n) => { const i = parseInt(n, 10) - k.start; return i >= 0 && i < 26 ? k.alphabet[i] : '?'; };
      const t = squash(s);
      let words;
      if (k.format === 'dash') words = t.split(' ').map((w) => w.split('-').filter(Boolean).map(let_).join(''));
      else if (k.format === 'space') words = t.split('/').map((w) => squash(w).split(' ').filter(Boolean).map(let_).join(''));
      else if (k.format === 'zero') {
        words = [''];
        for (const n of t.split(/[\s,]+/).filter(Boolean)) {
          if (/^0+$/.test(n)) words.push(''); else words[words.length - 1] += let_(n);
        }
      }
      else words = t.split(' ').map((w) => (w.match(/\d\d/g) || []).map(let_).join(''));
      return words.filter(Boolean).join(' ');
    },
    ctNorm: squash,
    ratio: 2.6,
  });
  a1z26Stage('a1z26', A1Z26_FORMATS);
  a1z26Stage('a1z26_wb', A1Z26_FORMATS.filter((f) => f !== 'run'));

  // Polybius square (5x5 with I/J together, or 6x6 with digits).
  function squareSymbols(keyword, size) {
    const base = size === 5 ? 'ABCDEFGHIKLMNOPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const seen = new Set();
    const out = [];
    const kw = size === 5 ? jToI(String(keyword || '').toUpperCase()) : String(keyword || '').toUpperCase();
    for (const ch of kw + base) if (base.includes(ch) && !seen.has(ch)) { seen.add(ch); out.push(ch); }
    return out.join('');
  }
  stage('polybius', {
    name: 'Polybius Square', emits: 'text',
    fields: [
      F.keyword('Keyword for the square (blank = plain alphabet)'),
      F.num('size', 'Square size: 5 (I/J share a cell) or 6 (A-Z then 0-9)', 5, 6, 5),
      F.text('labels', 'Row/column labels (blank = 12345 / 123456)', ''),
    ],
    random: () => ({ keyword: Math.random() < 0.3 ? '' : randomWord(4, 9), size: Math.random() < 0.8 ? '5' : '6', labels: '' }),
    parse: (v) => {
      const size = toInt(v.size || '5', 'Size', 5, 6);
      const labels = String(v.labels || '').trim() || '123456'.slice(0, size);
      if (Array.from(labels).length !== size || new Set(labels).size !== size || /\s/.test(labels)) throw new Error(`Labels must be ${size} different characters.`);
      const keyword = onlyLetters(v.keyword);
      return { keyword, size, labels: Array.from(labels), square: squareSymbols(keyword, size) };
    },
    info: (k) => `${k.size}x${k.size} square=${k.square} labels=${k.labels.join('')}`,
    enc: (s, k) => {
      const t = k.size === 5 ? jToI(s) : s;
      return t.split('').map((ch) => { const i = k.square.indexOf(ch); return k.labels[Math.floor(i / k.size)] + k.labels[i % k.size]; }).join('');
    },
    dec: (s, k) => {
      const c = Array.from(s).filter((ch) => k.labels.includes(ch));
      let out = '';
      for (let i = 0; i + 1 < c.length; i += 2) out += k.square[k.labels.indexOf(c[i]) * k.size + k.labels.indexOf(c[i + 1])];
      return out;
    },
    ctNorm: rawText,
    ratio: 2,
  });

  // Tap code (prison knock code): 5x5 without K (K is tapped as C).
  const TAP_SQUARE = 'ABCDEFGHIJLMNOPQRSTUVWXYZ';
  stage('tap_code', {
    name: 'Tap Code', emits: 'text',
    info: () => 'square ABCDE/FGHIJ/LMNOP/QRSTU/VWXYZ, K=C',
    enc: (s) => s.replace(/K/g, 'C').split('').map((ch) => {
      const i = TAP_SQUARE.indexOf(ch);
      return '.'.repeat(Math.floor(i / 5) + 1) + ' ' + '.'.repeat((i % 5) + 1);
    }).join(' / '),
    dec: (s) => s.split('/').map((p) => {
      const g = squash(p).split(' ').filter(Boolean);
      return g.length === 2 ? TAP_SQUARE[(g[0].length - 1) * 5 + g[1].length - 1] || '?' : '?';
    }).join(''),
    ctNorm: (s) => squash(s.replace(/[^./ ]/g, ' ')),
    ratio: 8,
  });

  stage('nihilist', {
    name: 'Nihilist', emits: 'text',
    fields: [
      F.keyword('Square keyword'),
      F.text('key', 'Additive key word', 'e.g. RUSSIAN'),
      F.num('size', 'Square size: 5 (I/J together) or 6 (A-Z, 0-9)', 5, 6, 5),
    ],
    random: () => ({ keyword: randomWord(4, 9), key: randomWord(4, 8), size: Math.random() < 0.8 ? '5' : '6' }),
    parse: (v) => {
      const size = toInt(v.size || '5', 'Size', 5, 6);
      const keyword = needWord(v.keyword, 'Square keyword');
      const key = needWord(v.key, 'Additive key');
      return { keyword, key: size === 5 ? jToI(key) : key, size, square: squareSymbols(keyword, size) };
    },
    info: (k) => `${k.size}x${k.size} square=${k.square} key=${k.key}`,
    enc: (s, k) => {
      const num = (ch) => { const i = k.square.indexOf(ch); return 10 * (Math.floor(i / k.size) + 1) + (i % k.size) + 1; };
      const t = k.size === 5 ? jToI(s) : s;
      return t.split('').map((ch, i) => String(num(ch) + num(k.key[i % k.key.length]))).join(' ');
    },
    dec: (s, k) => {
      const num = (ch) => { const i = k.square.indexOf(ch); return 10 * (Math.floor(i / k.size) + 1) + (i % k.size) + 1; };
      return squash(s).split(' ').filter(Boolean).map((n, i) => {
        const v = parseInt(n, 10) - num(k.key[i % k.key.length]);
        const r = Math.floor(v / 10) - 1, c = (v % 10) - 1;
        return r >= 0 && r < k.size && c >= 0 && c < k.size ? k.square[r * k.size + c] : '?';
      }).join('');
    },
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
    ratio: 3,
  });

  // Straddling checkerboard: the 8 letters of ESTONIAR take one digit; two
  // blank columns of the top row become row numbers for the other 18 letters.
  const CHECKER_TOP = 'ESTONIAR';
  function checkerboard(keyword, blanks) {
    const mixed = keyedAlphabet26(keyword);
    const top = mixed.split('').filter((ch) => CHECKER_TOP.includes(ch));
    const rest = mixed.split('').filter((ch) => !CHECKER_TOP.includes(ch)).concat(['.', '/']);
    const enc = {}, dec = {};
    let t = 0;
    for (let d = 0; d < 10; d++) if (!blanks.includes(d)) { enc[top[t]] = String(d); dec[String(d)] = top[t]; t++; }
    blanks.forEach((b, r) => { for (let d = 0; d < 10; d++) { const ch = rest[r * 10 + d]; enc[ch] = `${b}${d}`; dec[`${b}${d}`] = ch; } });
    return { enc, dec, blanks, top: top.join(''), rows: rest.join('') };
  }
  stage('checkerboard', {
    name: 'Straddling Checkerboard', emits: 'text',
    fields: [F.keyword('Keyword (mixes the alphabet)'), F.text('blanks', 'Two blank top-row columns (digits), e.g. 2,6', '2,6')],
    random: () => {
      const a = randInt(0, 9);
      let b = randInt(0, 9);
      while (b === a) b = randInt(0, 9);
      return { keyword: randomWord(4, 10), blanks: `${Math.min(a, b)},${Math.max(a, b)}` };
    },
    parse: (v) => {
      const keyword = needWord(v.keyword, 'Keyword');
      const blanks = String(v.blanks || '').replace(/[^0-9]/g, '').split('').map(Number);
      if (blanks.length !== 2 || blanks[0] === blanks[1]) throw new Error('Give two different blank columns, e.g. 2,6.');
      return Object.assign({ keyword }, checkerboard(keyword, blanks));
    },
    info: (k) => `keyword=${k.keyword} blanks=${k.blanks.join(',')} top=${k.top}`,
    enc: (s, k) => s.split('').map((ch) => k.enc[ch]).join(''),
    dec: (s, k) => {
      const d = s.replace(/[^0-9]/g, '');
      let out = '';
      for (let i = 0; i < d.length; i++) {
        if (k.blanks.includes(+d[i])) { out += k.dec[d.substr(i, 2)] || '?'; i++; } else out += k.dec[d[i]] || '?';
      }
      return out;
    },
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 1.5,
  });

  // Phone keypad (ITU layout: 2 ABC ... 7 PQRS ... 9 WXYZ).
  const KEYPAD = ['', '', 'ABC', 'DEF', 'GHI', 'JKL', 'MNO', 'PQRS', 'TUV', 'WXYZ'];
  const KEYPOS = {};
  KEYPAD.forEach((ls, d) => ls.split('').forEach((ch, p) => { KEYPOS[ch] = [d, p + 1]; }));
  stage('keypad_multitap', {
    name: 'Phone Keypad (Multi-tap)', accepts: 'words', emits: 'text',
    info: () => 'multi-tap, 0 = word space',
    enc: (s) => s.split(' ').filter(Boolean).map((w) => w.split('').map((ch) => String(KEYPOS[ch][0]).repeat(KEYPOS[ch][1])).join(' ')).join(' 0 '),
    dec: (s) => squash(s).split(' 0 ').map((w) => squash(w).split(' ').filter(Boolean).map((t) => (KEYPAD[+t[0]] || '')[t.length - 1] || '?').join('')).join(' '),
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
    ratio: 3.2,
  });
  stage('keypad_position', {
    name: 'Phone Keypad (Key + Position)', emits: 'text',
    info: () => 'key digit + press count',
    enc: (s) => s.split('').map((ch) => `${KEYPOS[ch][0]}${KEYPOS[ch][1]}`).join(''),
    dec: (s) => (s.replace(/[^0-9]/g, '').match(/\d\d/g) || []).map((p) => (KEYPAD[+p[0]] || '')[+p[1] - 1] || '?').join(''),
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 2,
  });

  // QWERTY keyboard.
  const QWERTY = ['QWERTYUIOP', 'ASDFGHJKL', 'ZXCVBNM'];
  const QPOS = {};
  QWERTY.forEach((row, r) => row.split('').forEach((ch, c) => { QPOS[ch] = [r, c]; }));
  stage('keyboard_shift', {
    name: 'Keyboard Shift', lp: true,
    fields: [F.text('direction', 'Direction along the QWERTY row: right or left (wraps within the row)', 'right'), F.num('amount', 'Keys to move (1-3)', 1, 3, 1)],
    random: () => ({ direction: randChoice(['right', 'left']), amount: String(Math.random() < 0.7 ? 1 : randInt(2, 3)) }),
    parse: (v) => ({ direction: oneOf(v.direction, 'Direction', ['right', 'left']), amount: toInt(v.amount, 'Keys to move', 1, 3) }),
    info: (k) => `QWERTY ${k.direction} ${k.amount}`,
    enc: (s, k) => s.split('').map((ch) => { const [r, c] = QPOS[ch]; const row = QWERTY[r]; return row[mod(c + (k.direction === 'right' ? k.amount : -k.amount), row.length)]; }).join(''),
    dec: (s, k) => s.split('').map((ch) => { const [r, c] = QPOS[ch]; const row = QWERTY[r]; return row[mod(c - (k.direction === 'right' ? k.amount : -k.amount), row.length)]; }).join(''),
  });
  stage('keyboard_coords', {
    name: 'Keyboard Coordinates', emits: 'text',
    info: () => 'QWERTY row (1-3) + column (1-9, 0 = 10th)',
    enc: (s) => s.split('').map((ch) => `${QPOS[ch][0] + 1}${(QPOS[ch][1] + 1) % 10}`).join(''),
    dec: (s) => (s.replace(/[^0-9]/g, '').match(/\d\d/g) || []).map((p) => { const row = QWERTY[+p[0] - 1]; const c = (+p[1] + 9) % 10; return (row && row[c]) || '?'; }).join(''),
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 2,
  });

  // Japanese JIS keyboard with kana input switched on: each Latin key types the
  // kana printed on it (A=ち, B=こ, ... Z=つ), the classic "keyboard cipher" of
  // Japanese schoolchildren and the usual wrong-input-mode accident.
  const JIS_KANA = { A: 'ち', B: 'こ', C: 'そ', D: 'し', E: 'い', F: 'は', G: 'き', H: 'く', I: 'に', J: 'ま', K: 'の', L: 'り', M: 'も', N: 'み', O: 'ら', P: 'せ', Q: 'た', R: 'す', S: 'と', T: 'か', U: 'な', V: 'ひ', W: 'て', X: 'さ', Y: 'ん', Z: 'つ' };
  const JIS_KANA_INV = {};
  Object.keys(JIS_KANA).forEach((ch) => { JIS_KANA_INV[JIS_KANA[ch]] = ch; });
  stage('jis_kana_keyboard', {
    name: 'JIS Kana Keyboard', emits: 'text',
    info: () => 'letter key -> kana printed on it (JIS kana layout)',
    enc: (s) => s.split('').map((ch) => JIS_KANA[ch]).join(''),
    dec: (s) => Array.from(s).map((ch) => JIS_KANA_INV[ch] || '?').join(''),
    ctNorm: (s) => Array.from(s).filter((ch) => JIS_KANA_INV[ch]).join(''),
    ratio: 1,
  });

  // Japanese pocket-bell (pager) "free word" code, Latin part: two digits per
  // letter, row 1-6 then column 6,7,8,9,0 (A=16 ... E=10, F=26 ... Z=66);
  // the kana sit in columns 1-5 of the same 10x10 table.
  const PAGER_COLS = '67890';
  stage('pager_code', {
    name: 'Pocket-Bell Pager Code', emits: 'text',
    info: () => 'row 1-6 + column 6,7,8,9,0 (A=16, Z=66)',
    enc: (s) => s.split('').map((ch) => { const i = ch.charCodeAt(0) - 65; return `${Math.floor(i / 5) + 1}${PAGER_COLS[i % 5]}`; }).join(''),
    dec: (s) => (s.replace(/[^0-9]/g, '').match(/\d\d/g) || []).map((p) => { const r = +p[0], c = PAGER_COLS.indexOf(p[1]); const i = (r - 1) * 5 + c; return r >= 1 && c >= 0 && i < 26 ? String.fromCharCode(65 + i) : '?'; }).join(''),
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 2,
  });

  // Letter numbers written in another base with chosen digit symbols
  // (ternary tiles, base-4 DNA letters ACGT, a keyword's letters as digits ...).
  const DIGITS36 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  stage('base_n', {
    name: 'Base-N Letter Code', emits: 'text',
    fields: [
      F.num('base', 'Base (2-36)', 2, 36, 3),
      F.text('digits', 'Digit symbols, one per digit value (blank = 0-9A-Z)', 'e.g. 012 or ACGT'),
      F.num('start', 'Value of A (0 or 1)', 0, 1, 1),
      F.text('sep', 'Separator between letters: space or none', 'space'),
    ],
    random: () => {
      const r = Math.random();
      if (r < 0.3) return { base: '3', digits: '', start: String(randInt(0, 1)), sep: 'space' };
      if (r < 0.45) return { base: '4', digits: 'ACGT', start: '0', sep: 'none' };
      if (r < 0.6) return { base: '2', digits: '', start: '1', sep: 'space' };
      if (r < 0.75) return { base: '8', digits: pickDistinctLetterWord(8, 8), start: '1', sep: 'space' };
      return { base: String(randChoice([4, 5, 6, 7, 9])), digits: '', start: String(randInt(0, 1)), sep: randChoice(['space', 'none']) };
    },
    parse: (v) => {
      const base = toInt(v.base, 'Base', 2, 36);
      const ds = Array.from(String(v.digits || '').trim() || DIGITS36.slice(0, base));
      if (ds.length !== base || new Set(ds).size !== base || ds.some((d) => /\s/.test(d))) throw new Error(`Digit symbols must be ${base} different characters.`);
      const start = toInt(v.start == null || v.start === '' ? '1' : v.start, 'Value of A', 0, 1);
      const sep = oneOf(v.sep || 'space', 'Separator', ['space', 'none']);
      let width = 1;
      while (Math.pow(base, width) <= start + 25) width++;
      return { base, digits: ds, start, sep, width };
    },
    info: (k) => `base ${k.base} digits=${k.digits.join('')} A=${k.start} width=${k.width} sep=${k.sep}`,
    enc: (s, k) => s.split('').map((ch) => {
      let v = letterNum(ch) + k.start;
      const out = [];
      for (let i = 0; i < k.width; i++) { out.unshift(k.digits[v % k.base]); v = Math.floor(v / k.base); }
      return out.join('');
    }).join(k.sep === 'space' ? ' ' : ''),
    dec: (s, k) => {
      const chars = Array.from(s).filter((ch) => k.digits.includes(ch));
      let out = '';
      for (let i = 0; i + k.width <= chars.length; i += k.width) {
        let v = 0;
        for (let j = 0; j < k.width; j++) v = v * k.base + k.digits.indexOf(chars[i + j]);
        const x = v - k.start;
        out += x >= 0 && x < 26 ? ALPHABET[x] : '?';
      }
      return out;
    },
    ctNorm: rawText,
    ratio: 3,
  });

  // Each word read as one base-27 numeral (A=1 ... Z=26) and written in another base.
  stage('word_numbers', {
    name: 'Words as Base-27 Numbers', accepts: 'words', emits: 'text',
    fields: [F.num('outBase', 'Base the numbers are written in (2-36)', 2, 36, 10)],
    random: () => ({ outBase: String(randChoice([10, 10, 10, 16, 8, 36])) }),
    parse: (v) => ({ outBase: toInt(v.outBase || '10', 'Output base', 2, 36) }),
    info: (k) => `base 27 -> base ${k.outBase}`,
    enc: (s, k) => s.split(' ').filter(Boolean).map((w) => {
      let v = 0n;
      for (const ch of w) v = v * 27n + BigInt(letterNum(ch) + 1);
      return v.toString(k.outBase).toUpperCase();
    }).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((tok) => {
      let v = 0n;
      for (const ch of tok.toUpperCase()) {
        const d = DIGITS36.indexOf(ch);
        if (d < 0 || d >= k.outBase) return '?';
        v = v * BigInt(k.outBase) + BigInt(d);
      }
      let w = '';
      while (v > 0n) { const d = Number(v % 27n); if (d === 0) return '?'; w = ALPHABET[d - 1] + w; v /= 27n; }
      return w;
    }).join(' '),
    ctNorm: squash,
    ratio: 1.3,
  });

  // Book cipher: each letter is the number of a word (in the key text) that
  // starts with it, chosen at random; a letter that starts no word is given
  // as word.letter.
  stage('book_cipher', {
    name: 'Book Cipher', emits: 'text',
    fields: [F.area('keyText', 'Key text (the "book"): a few hundred words or more'), F.text('source', 'Source label for the key info (optional)', '')],
    random: () => {
      const corpora = global.CIPHERGEN_CORPORA || [];
      // Prefer a passage that has every letter somewhere (rare letters can
      // then still be given as word.letter).
      let best = null;
      for (let tries = 0; tries < 40; tries++) {
        const src = randChoice(corpora);
        const words = src.text.split(' ').filter(Boolean);
        const len = Math.min(words.length, 800 + 200 * Math.floor(tries / 10));
        const start = randInt(0, Math.max(0, words.length - len));
        const text = words.slice(start, start + len).join(' ');
        const cover = new Set(text.replace(/[^A-Z]/g, '')).size;
        const cand = { keyText: text, source: `${src.file} words ${start + 1}-${start + len}`, cover };
        if (!best || cover > best.cover) best = cand;
        if (cover === 26) break;
      }
      return { keyText: best.keyText, source: best.source };
    },
    parse: (v) => {
      const words = wordsOf(v.keyText).split(' ').filter(Boolean);
      if (words.length < 20) throw new Error('The key text needs at least 20 words.');
      const byInitial = {};
      words.forEach((w, i) => { (byInitial[w[0]] = byInitial[w[0]] || []).push(i + 1); });
      return { words, byInitial, source: String(v.source || '').trim() };
    },
    info: (k) => `book=${k.source || k.words.slice(0, 6).join(' ') + ' ...'} (${k.words.length} words)`,
    enc: (s, k) => s.split('').map((ch) => {
      const list = k.byInitial[ch];
      if (list) return String(randChoice(list));
      const hits = [];
      k.words.forEach((w, i) => { const p = w.indexOf(ch); if (p >= 0) hits.push(`${i + 1}.${p + 1}`); });
      if (!hits.length) throw new Error(`The key text has no letter ${ch}.`);
      return randChoice(hits);
    }).join(', '),
    dec: (s, k) => (s.match(/\d+(\.\d+)?/g) || []).map((tok) => {
      const [w, p] = tok.split('.').map(Number);
      const word = k.words[w - 1];
      return word ? (p ? word[p - 1] || '?' : word[0]) : '?';
    }).join(''),
    ctNorm: (s) => s.replace(/[^0-9.,\s]/g, ''),
    ratio: 4.5,
  });

  // Greek-lettered book cipher: the key text is cut into 24 "books" lettered
  // Α-Ω, the way Homer's Iliad is cited (Σ 11 = book 18, line 11). Each
  // letter becomes book letter + number of a word in that book that starts
  // with it, chosen at random; a letter that starts no word is given as
  // book letter + word.letter. Tokens are joined alternately by / and |, as
  // in the r/ciphers post "If anyone knows cipher codes help me decode this!!"
  // (1yu7244, unsolved), whose tokens look like Σ11/Ξ375|Α3/Δ23|...
  const GREEK_BOOKS = 'ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩ';
  stage('greek_book_cipher', {
    name: 'Greek-Lettered Book Cipher', emits: 'text',
    fields: [F.area('keyText', 'Key text (the "book"), cut into 24 books lettered Α-Ω: a few thousand words'), F.text('source', 'Source label for the key info (optional)', '')],
    random: () => {
      const all = global.CIPHERGEN_CORPORA || [];
      const long = all.filter((c) => c.text.split(' ').length >= 1200);
      const corpora = long.length ? long : all;
      let best = null;
      for (let tries = 0; tries < 40; tries++) {
        const src = randChoice(corpora);
        const words = src.text.split(' ').filter(Boolean);
        const len = Math.min(words.length, 2400);
        const start = randInt(0, Math.max(0, words.length - len));
        const text = words.slice(start, start + len).join(' ');
        const cover = new Set(text.replace(/[^A-Z]/g, '')).size;
        const cand = { keyText: text, source: `${src.file} words ${start + 1}-${start + len}`, cover };
        if (!best || cover > best.cover) best = cand;
        if (cover === 26) break;
      }
      return { keyText: best.keyText, source: best.source };
    },
    parse: (v) => {
      const words = wordsOf(v.keyText).split(' ').filter(Boolean);
      if (words.length < 240) throw new Error('The key text needs at least 240 words (10 per book).');
      const books = [];
      for (let b = 0; b < 24; b++) books.push(words.slice(Math.floor((b * words.length) / 24), Math.floor(((b + 1) * words.length) / 24)));
      const byInitial = {};
      books.forEach((bw, b) => bw.forEach((w, i) => { (byInitial[w[0]] = byInitial[w[0]] || []).push([b, i + 1]); }));
      return { books, byInitial, nWords: words.length, source: String(v.source || '').trim() };
    },
    info: (k) => `book=${k.source || k.books[0].slice(0, 6).join(' ') + ' ...'} (${k.nWords} words, 24 books of ~${Math.round(k.nWords / 24)})`,
    enc: (s, k) => s.split('').map((ch) => {
      const list = k.byInitial[ch];
      if (list) { const [b, i] = randChoice(list); return GREEK_BOOKS[b] + i; }
      const hits = [];
      k.books.forEach((bw, b) => bw.forEach((w, i) => { const p = w.indexOf(ch); if (p >= 0) hits.push(`${GREEK_BOOKS[b]}${i + 1}.${p + 1}`); }));
      if (!hits.length) throw new Error(`The key text has no letter ${ch}.`);
      return randChoice(hits);
    }).map((t, i) => (i ? (i % 2 ? '/' : '|') : '') + t).join(''),
    dec: (s, k) => (s.match(/[Α-Ω]\d+(\.\d+)?/g) || []).map((tok) => {
      const b = GREEK_BOOKS.indexOf(tok[0]);
      const [w, p] = tok.slice(1).split('.').map(Number);
      const word = b >= 0 ? k.books[b][w - 1] : null;
      return word ? (p ? word[p - 1] || '?' : word[0]) : '?';
    }).join(''),
    ctNorm: (s) => s.replace(/[^Α-Ω0-9./|]/g, ''),
    ratio: 4,
  });

  // One-part code: an alphabetical code book (code numbers rise with the
  // alphabet, with random gaps); words not in it are spelled with letter codes.
  const codeBookCache = new Map();
  function codeBook(seed) {
    if (codeBookCache.has(seed)) return codeBookCache.get(seed);
    const rng = rngFor('CODEBOOK', seed);
    const words = Array.from(new Set((global.CIPHERGEN_DICTIONARY_TOP80 || []).filter((w) => w.length >= 2).slice(0, 3000)));
    const entries = words.concat(ALPHABET.split('')).sort();
    const enc = {}, dec = {};
    let code = 10000 + Math.floor(rng() * 5000);
    for (const e of entries) { enc[e] = String(code); dec[code] = e; code += 1 + Math.floor(rng() * 9); }
    const t = { enc, dec, size: entries.length };
    codeBookCache.set(seed, t);
    return t;
  }
  stage('one_part_code', {
    name: 'One-Part Code', accepts: 'words', emits: 'text',
    fields: [F.keyword('Seed word (picks the code numbers)')],
    random: () => ({ keyword: randomWord(5, 9) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Seed word'); return { keyword, t: codeBook(keyword) }; },
    info: (k) => `seed=${k.keyword} (${k.t.size} entries, 5-figure groups, alphabetical)`,
    enc: (s, k) => s.split(' ').filter(Boolean).map((w) => (w.length > 1 && k.t.enc[w] ? k.t.enc[w] : w.split('').map((ch) => k.t.enc[ch]).join(' '))).join(' '),
    dec: (s, k) => squash(squash(s).split(' ').map((c) => { const u = k.t.dec[c]; return !u ? ' ? ' : u.length > 1 ? ` ${u} ` : u; }).join('')),
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
    ratio: 3,
  });

  // Letter value (A=1) times its position in the message.
  stage('letter_times_position', {
    name: 'Letter x Position', emits: 'text',
    fields: [F.num('start', 'Number of the first position (usually 1)', 1, 100, 1)],
    random: () => ({ start: String(Math.random() < 0.8 ? 1 : randInt(2, 20)) }),
    parse: (v) => ({ start: toInt(v.start || '1', 'First position', 1, 100) }),
    info: (k) => `value x (position+${k.start - 1})`,
    enc: (s, k) => s.split('').map((ch, i) => String((letterNum(ch) + 1) * (i + k.start))).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((n, i) => {
      const p = i + k.start, v = parseInt(n, 10);
      return v % p === 0 && v / p >= 1 && v / p <= 26 ? ALPHABET[v / p - 1] : '?';
    }).join(''),
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
    ratio: 4,
  });

  // ======================================================================
  // ENCODINGS
  // ======================================================================
  const MORSE = {
    A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....', I: '..', J: '.---', K: '-.-', L: '.-..',
    M: '--', N: '-.', O: '---', P: '.--.', Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-',
    Y: '-.--', Z: '--..', 0: '-----', 1: '.----', 2: '..---', 3: '...--', 4: '....-', 5: '.....', 6: '-....', 7: '--...',
    8: '---..', 9: '----.', '.': '.-.-.-', ',': '--..--', '?': '..--..', '/': '-..-.', '=': '-...-', '+': '.-.-.', '-': '-....-',
    "'": '.----.', '!': '-.-.--', '(': '-.--.', ')': '-.--.-', ':': '---...', ';': '-.-.-.', '"': '.-..-.', '@': '.--.-.', '&': '.-...',
  };
  const MORSE_REV = {};
  Object.keys(MORSE).forEach((ch) => { MORSE_REV[MORSE[ch]] = ch; });
  stage('morse', {
    name: 'Morse', accepts: 'text', emits: 'text',
    fields: [F.text('dot', 'Dot symbol', '.'), F.text('dash', 'Dash symbol', '-')],
    random: () => (Math.random() < 0.8 ? { dot: '.', dash: '-' } : randChoice([{ dot: '0', dash: '1' }, { dot: '•', dash: '—' }, { dot: 'I', dash: 'O' }])),
    parse: (v) => {
      const dot = Array.from(String(v.dot == null || v.dot === '' ? '.' : v.dot).trim());
      const dash = Array.from(String(v.dash == null || v.dash === '' ? '-' : v.dash).trim());
      if (dot.length !== 1 || dash.length !== 1 || dot[0] === dash[0] || /[\s/]/.test(dot[0] + dash[0])) throw new Error('Dot and dash must be two different single characters (not space or /).');
      return { dot: dot[0], dash: dash[0] };
    },
    info: (k) => `dot=${k.dot} dash=${k.dash}, letters split by space, words by /`,
    enc: (s, k) => s.toUpperCase().trim().split(/\s+/).filter(Boolean).map((w) => Array.from(w).map((ch) => {
      const m = MORSE[ch];
      if (!m) throw new Error(`Morse has no code for "${ch}".`);
      return m.replace(/\./g, '\u0001').replace(/-/g, k.dash).replace(/\u0001/g, k.dot);
    }).join(' ')).join(' / '),
    dec: (s, k) => squash(s).split('/').map((w) => squash(w).split(' ').filter(Boolean).map((t) => {
      const m = Array.from(t).map((ch) => (ch === k.dot ? '.' : ch === k.dash ? '-' : '?')).join('');
      return MORSE_REV[m] || '?';
    }).join('')).filter(Boolean).join(' '),
    ctNorm: squash,
    ratio: 4,
  });

  const BACON24 = 'ABCDEFGHIKLMNOPQRSTUWXYZ';
  stage('bacon', {
    name: 'Bacon', emits: 'text',
    fields: [F.num('version', 'Alphabet: 24 (I/J and U/V share codes) or 26', 24, 26, 26), F.text('symbols', 'The two symbols (A-form, B-form)', 'AB')],
    random: () => ({ version: randChoice(['24', '26']), symbols: Math.random() < 0.7 ? 'AB' : randChoice(['01', 'ab', '.-', 'XO']) }),
    parse: (v) => {
      const version = toInt(v.version || '26', 'Alphabet', 24, 26);
      if (version === 25) throw new Error('Alphabet must be 24 or 26.');
      const sym = Array.from(String(v.symbols || 'AB').trim());
      if (sym.length !== 2 || sym[0] === sym[1]) throw new Error('Give two different symbols, e.g. AB.');
      return { version, sym, alpha: version === 24 ? BACON24 : ALPHABET };
    },
    info: (k) => `${k.version}-letter, symbols=${k.sym.join('')}`,
    enc: (s, k) => {
      const t = k.version === 24 ? s.replace(/J/g, 'I').replace(/V/g, 'U') : s;
      return t.split('').map((ch) => k.alpha.indexOf(ch).toString(2).padStart(5, '0').replace(/./g, (b) => k.sym[+b])).join(' ');
    },
    dec: (s, k) => {
      const bits = Array.from(s).filter((ch) => ch === k.sym[0] || ch === k.sym[1]).map((ch) => (ch === k.sym[1] ? '1' : '0')).join('');
      return (bits.match(/.{5}/g) || []).map((b) => k.alpha[parseInt(b, 2)] || '?').join('');
    },
    ctNorm: rawText,
    ratio: 6,
  });

  function asciiStage(id, name, radix, width) {
    return stage(id, {
      name, accepts: 'text', emits: 'text',
      fields: radix === 10 ? [] : [F.text('sep', 'Separator between bytes: space or none', 'space')],
      random: () => ({ sep: radix === 10 || Math.random() < 0.75 ? 'space' : 'none' }),
      parse: (v) => ({ sep: radix === 10 ? 'space' : oneOf(v.sep || 'space', 'Separator', ['space', 'none']) }),
      info: (k) => `UTF-8 bytes in base ${radix}${k.sep === 'none' ? ', run together' : ''}`,
      enc: (s, k) => utf8(s).map((b) => (width ? b.toString(radix).toUpperCase().padStart(width, '0') : String(b))).join(k.sep === 'space' ? ' ' : ''),
      dec: (s, k) => {
        let toks;
        if (k.sep === 'none' && width) toks = s.replace(/\s+/g, '').match(new RegExp(`.{1,${width}}`, 'g')) || [];
        else toks = squash(s).split(' ').filter(Boolean);
        return fromUtf8(toks.map((t) => parseInt(t, radix) & 255));
      },
      ctNorm: trimText,
      ratio: (width || 3) + 1,
    });
  }
  asciiStage('ascii_bin', 'ASCII Binary', 2, 8);
  asciiStage('ascii_oct', 'ASCII Octal', 8, 3);
  asciiStage('ascii_dec', 'ASCII Decimal', 10, 0);
  asciiStage('ascii_hex', 'ASCII Hex', 16, 2);

  const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64_DIGITS_FIRST = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/';
  function b64enc(bytes, alpha) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
      const left = bytes.length - i;
      out += alpha[(n >> 18) & 63] + alpha[(n >> 12) & 63] + (left > 1 ? alpha[(n >> 6) & 63] : '=') + (left > 2 ? alpha[n & 63] : '=');
    }
    return out;
  }
  function b64dec(s, alpha) {
    const vals = Array.from(s).filter((ch) => ch !== '=' && alpha.includes(ch)).map((ch) => alpha.indexOf(ch));
    const out = [];
    for (let i = 0; i < vals.length; i += 4) {
      const n = (vals[i] << 18) | ((vals[i + 1] || 0) << 12) | ((vals[i + 2] || 0) << 6) | (vals[i + 3] || 0);
      const cnt = Math.min(4, vals.length - i);
      if (cnt > 1) out.push((n >> 16) & 255);
      if (cnt > 2) out.push((n >> 8) & 255);
      if (cnt > 3) out.push(n & 255);
    }
    return out;
  }
  stage('base64', {
    name: 'Base64', accepts: 'text', emits: 'text',
    fields: [F.text('alphabet', 'Alphabet: blank = standard, or 64 characters (e.g. digits first)', '')],
    random: () => {
      const r = Math.random();
      if (r < 0.7) return { alphabet: '' };
      if (r < 0.85) return { alphabet: B64_DIGITS_FIRST };
      const kw = randomWord(5, 10);
      const seen = new Set();
      return { alphabet: Array.from(kw + kw.toLowerCase() + B64_STD).filter((ch) => !seen.has(ch) && seen.add(ch)).join('') };
    },
    parse: (v) => {
      const a = String(v.alphabet || '').trim() || B64_STD;
      if (Array.from(a).length !== 64 || new Set(a).size !== 64 || a.includes('=')) throw new Error('The alphabet must be 64 different characters (no =).');
      return { alphabet: a };
    },
    info: (k) => (k.alphabet === B64_STD ? 'standard alphabet' : `alphabet=${k.alphabet}`),
    enc: (s, k) => b64enc(utf8(s), k.alphabet),
    dec: (s, k) => fromUtf8(b64dec(s, k.alphabet)),
    ctNorm: (s) => s.replace(/\s+/g, ''),
    ratio: 1.34,
  });
  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  stage('base32', {
    name: 'Base32', accepts: 'text', emits: 'text',
    info: () => 'RFC 4648',
    enc: (s) => {
      const bytes = utf8(s);
      let bits = '', out = '';
      bytes.forEach((b) => { bits += b.toString(2).padStart(8, '0'); });
      for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.substr(i, 5).padEnd(5, '0'), 2)];
      while (out.length % 8) out += '=';
      return out;
    },
    dec: (s) => {
      let bits = '';
      for (const ch of s.toUpperCase()) { const i = B32.indexOf(ch); if (i >= 0) bits += i.toString(2).padStart(5, '0'); }
      const out = [];
      for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.substr(i, 8), 2));
      return fromUtf8(out);
    },
    ctNorm: (s) => s.replace(/\s+/g, ''),
    ratio: 1.6,
  });

  // ITA2 (Baudot-Murray) letter-shift codes, written most significant bit first.
  const ITA2 = { A: 3, B: 25, C: 14, D: 9, E: 1, F: 13, G: 26, H: 20, I: 6, J: 11, K: 15, L: 18, M: 28, N: 12, O: 24, P: 22, Q: 23, R: 10, S: 5, T: 16, U: 7, V: 30, W: 19, X: 29, Y: 21, Z: 17, ' ': 4 };
  const ITA2_REV = {};
  Object.keys(ITA2).forEach((ch) => { ITA2_REV[ITA2[ch]] = ch; });
  stage('baudot', {
    name: 'Baudot (ITA2)', accepts: 'words', emits: 'text',
    info: () => 'ITA2 letters, 5 bits each (space = 00100)',
    enc: (s) => Array.from(s).map((ch) => ITA2[ch].toString(2).padStart(5, '0')).join(' '),
    dec: (s) => squash((s.replace(/[^01]/g, '').match(/.{5}/g) || []).map((b) => ITA2_REV[parseInt(b, 2)] || '?').join('')),
    ctNorm: (s) => squash(s.replace(/[^01]/g, ' ')),
    ratio: 6,
  });
  const BRAILLE = tokenTable(ALPHABET, Array.from('⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵'));
  stage('braille', {
    name: 'Braille', accepts: 'words', emits: 'text',
    info: () => 'grade 1 letters',
    enc: (s) => Array.from(s).map((ch) => (ch === ' ' ? ' ' : BRAILLE.enc[ch])).join(''),
    dec: (s) => squash(Array.from(s).map((ch) => (ch === ' ' || ch === '⠀' ? ' ' : BRAILLE.dec[ch] || '?')).join('')),
    ctNorm: squash,
  });
  // Flag semaphore: arm positions 1-8 clockwise from straight down, drawn as arrows.
  const SEM_ARROWS = ['', '↓', '↙', '←', '↖', '↑', '↗', '→', '↘'];
  const SEM_PAIRS = ['12', '13', '14', '15', '16', '17', '18', '23', '24', '57', '25', '26', '27', '28', '34', '35', '36', '37', '38', '45', '46', '58', '67', '68', '47', '78'];
  const SEMAPHORE = tokenTable(ALPHABET, SEM_PAIRS.map((p) => SEM_ARROWS[+p[0]] + SEM_ARROWS[+p[1]]));
  stage('semaphore', {
    name: 'Flag Semaphore', accepts: 'words', emits: 'text',
    info: () => 'two arm directions per letter',
    enc: (s) => s.split(' ').filter(Boolean).map((w) => w.split('').map((ch) => SEMAPHORE.enc[ch]).join(' ')).join(' / '),
    dec: (s) => squash(s).split('/').map((w) => squash(w).split(' ').filter(Boolean).map((t) => SEMAPHORE.dec[t] || '?').join('')).filter(Boolean).join(' '),
    ctNorm: squash,
    ratio: 3,
  });
  // Seven-segment display code: each letter is drawn as a 7-segment display
  // character and written down as its segment set. Segments a-g are the usual
  // ones (a top, b upper right, c lower right, d bottom, e lower left, f upper
  // left, g middle); the decimal form is the dCode bitmask a=1 b=2 c=4 d=8
  // e=16 f=32 g=64, and a blank cell (0) is a word break. Fonts: "common"
  // display letters (one fixed pattern per letter: A=abcefg, b=cdefg, C=adef
  // ...), "ukaliq" (Henrik Theiling's Ukaliq conscript, which gives every one
  // of the 128 patterns a meaning; its letters a-z), or "keyed" (26 random
  // patterns drawn from the 127 non-blank ones by a seed word: a substitution
  // into segment shapes). Added for the r/codes 1g2j6zc Seattle Priority Mail
  // sticker, whose 120 glyphs are 7-segment patterns.
  const SEG7_COMMON = [119, 124, 57, 94, 121, 113, 61, 118, 48, 30, 117, 56, 21, 84, 63, 115, 103, 80, 109, 120, 62, 28, 42, 73, 110, 91];
  // Ukaliq letters a-z (code points EE41 EE73 ... EE11); the low 7 bits of a
  // Ukaliq code point are its segments with c=1 f=2 e=4 b=8 d=16 a=32 g=64.
  const SEG7_UKALIQ_LOW = [0x41, 0x73, 0x7E, 0x77, 0x2C, 0x6B, 0x75, 0x69, 0x2E, 0x4C, 0x7D, 0x37, 0x3B, 0x3F, 0x29, 0x7B, 0x7A, 0x4F, 0x19, 0x7F, 0x2B, 0x63, 0x43, 0x6D, 0x26, 0x11];
  const UKALIQ_BIT_TO_SEG = [[1, 4], [2, 32], [4, 16], [8, 2], [16, 8], [32, 1], [64, 64]]; // [ukaliq bit, dCode bit]
  const SEG7_UKALIQ = SEG7_UKALIQ_LOW.map((u) => UKALIQ_BIT_TO_SEG.reduce((m, [ub, sb]) => m | (u & ub ? sb : 0), 0));
  const SEG7_FONTS = ['common', 'ukaliq', 'keyed'];
  const SEG7_FORMATS = ['decimal', 'hex', 'segments'];
  function seg7Table(font, seed) {
    if (font === 'common') return SEG7_COMMON;
    if (font === 'ukaliq') return SEG7_UKALIQ;
    const pool = [];
    for (let v = 1; v < 128; v++) pool.push(v);
    return shuffled(pool, rngFor('SEG7', seed)).slice(0, 26);
  }
  const seg7Letters = (v) => 'abcdefg'.split('').filter((_, i) => v & (1 << i)).join('');
  function seg7Token(v, fmt) {
    if (fmt === 'hex') return v.toString(16).toUpperCase().padStart(2, '0');
    if (fmt === 'segments') return v ? seg7Letters(v) : '-';
    return String(v);
  }
  function seg7Value(tok, fmt) {
    if (fmt === 'hex') return /^[0-9A-Fa-f]{1,2}$/.test(tok) ? parseInt(tok, 16) : -1;
    if (fmt === 'segments') {
      if (tok === '-' || tok === '0') return 0;
      if (!/^[a-gA-G]+$/.test(tok)) return -1;
      return Array.from(tok.toLowerCase()).reduce((m, ch) => m | (1 << (ch.charCodeAt(0) - 97)), 0);
    }
    return /^\d{1,3}$/.test(tok) ? parseInt(tok, 10) : -1;
  }
  stage('seven_segment', {
    name: 'Seven-Segment Display Code', accepts: 'words', emits: 'text',
    fields: [
      F.text('font', 'Letter shapes: common (display letters), ukaliq (Ukaliq conscript letters) or keyed (random patterns from the seed word)', 'common'),
      F.text('format', 'Written as: decimal (a=1 b=2 c=4 d=8 e=16 f=32 g=64), hex, or segments (letters a-g)', 'decimal'),
      F.keyword('Seed word (keyed shapes only)'),
    ],
    random: () => ({ font: randChoice(SEG7_FONTS), format: randChoice(SEG7_FORMATS), keyword: randomWord(4, 9) }),
    parse: (v) => {
      const font = oneOf(v.font || 'common', 'Letter shapes', SEG7_FONTS);
      const format = oneOf(v.format || 'decimal', 'Written as', SEG7_FORMATS);
      const keyword = font === 'keyed' ? needWord(v.keyword, 'Seed word') : '';
      const table = seg7Table(font, keyword);
      const dec = {};
      table.forEach((p, i) => { dec[p] = ALPHABET[i]; });
      return { font, format, keyword, table, dec };
    },
    info: (k) => `font=${k.font}${k.keyword ? ' seed=' + k.keyword : ''} format=${k.format} ` +
      ALPHABET.split('').map((ch, i) => `${ch}=${seg7Token(k.table[i], k.format)}`).join(' '),
    enc: (s, k) => squash(s).split(' ').map((w) => Array.from(w).map((ch) => seg7Token(k.table[ch.charCodeAt(0) - 65], k.format)).join(' ')).join(' ' + seg7Token(0, k.format) + ' '),
    dec: (s, k) => squash(squash(s).split(' ').map((t) => { const v = seg7Value(t, k.format); return v === 0 ? ' ' : k.dec[v] || '?'; }).join('')),
    ctNorm: squash,
    ratio: 4,
  });

  // ======================================================================
  // POLYALPHABETIC
  // ======================================================================
  stage('gronsfeld', {
    name: 'Gronsfeld', lp: true,
    fields: [F.text('digits', 'Key digits (each digit is a shift)', 'e.g. 31415')],
    random: () => ({ digits: Array.from({ length: randInt(4, 8) }, () => randInt(0, 9)).join('') }),
    parse: (v) => ({ digits: digitsOf(v.digits, 'Key digits').split('').map(Number) }),
    info: (k) => `key=${k.digits.join('')}`,
    enc: (s, k) => mapLetters(s, (i, x) => x + k.digits[i % k.digits.length]),
    dec: (s, k) => mapLetters(s, (i, x) => x - k.digits[i % k.digits.length]),
  });
  stage('gronsfeld_keyed', {
    name: 'Keyed Gronsfeld (Cipher Wheel)', lp: true,
    fields: [F.keyword('Alphabet keyword (the wheel\'s mixed alphabet)'), F.text('digits', 'Key digits (steps along the wheel)', 'e.g. 27182')],
    random: () => ({ keyword: randomWord(5, 10), digits: Array.from({ length: randInt(4, 8) }, () => randInt(0, 9)).join('') }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Alphabet keyword'); return { keyword, alphabet: keyedAlphabet26(keyword), digits: digitsOf(v.digits, 'Key digits').split('').map(Number) }; },
    info: (k) => `wheel=${k.alphabet} key=${k.digits.join('')}`,
    enc: (s, k) => s.split('').map((ch, i) => k.alphabet[mod(k.alphabet.indexOf(ch) + k.digits[i % k.digits.length], 26)]).join(''),
    dec: (s, k) => s.split('').map((ch, i) => k.alphabet[mod(k.alphabet.indexOf(ch) - k.digits[i % k.digits.length], 26)]).join(''),
  });
  stage('variant_beaufort', {
    name: 'Variant Beaufort', lp: true,
    fields: [F.keyword('Keyword')],
    random: () => ({ keyword: randomWord(4, 10) }),
    parse: (v) => ({ keyword: needWord(v.keyword, 'Keyword') }),
    info: (k) => `keyword=${k.keyword} (C = P - K)`,
    enc: (s, k) => mapLetters(s, (i, x) => x - letterNum(k.keyword[i % k.keyword.length])),
    dec: (s, k) => mapLetters(s, (i, x) => x + letterNum(k.keyword[i % k.keyword.length])),
  });
  stage('progressive_caesar', {
    name: 'Progressive Caesar', lp: true,
    fields: [F.num('start', 'Shift of the first letter (0-25)', 0, 25, 0), F.num('step', 'Added to the shift after every letter (1-25)', 1, 25, 1)],
    random: () => ({ start: String(randInt(0, 25)), step: String(Math.random() < 0.5 ? 1 : randInt(2, 25)) }),
    parse: (v) => ({ start: toInt(v.start, 'First shift', 0, 25), step: toInt(v.step, 'Step', 1, 25) }),
    info: (k) => `shift = ${k.start} + ${k.step}*i`,
    enc: (s, k) => mapLetters(s, (i, x) => x + k.start + k.step * i),
    dec: (s, k) => mapLetters(s, (i, x) => x - k.start - k.step * i),
  });
  function fibShifts(n, a, b) {
    const out = [];
    let x = a % 26, y = b % 26;
    for (let i = 0; i < n; i++) { out.push(x); [x, y] = [y, (x + y) % 26]; }
    return out;
  }
  stage('fibonacci_shift', {
    name: 'Fibonacci Shift', lp: true,
    fields: [F.text('seed', 'First two shifts (the rest add up like Fibonacci numbers), e.g. 1,2', '1,2')],
    random: () => (Math.random() < 0.6 ? { seed: randChoice(['1,2', '1,1', '0,1']) } : { seed: `${randInt(0, 25)},${randInt(1, 25)}` }),
    parse: (v) => {
      const p = String(v.seed || '').split(/[^0-9]+/).filter(Boolean).map(Number);
      if (p.length !== 2) throw new Error('Give the first two shifts, e.g. 1,2.');
      return { a: p[0], b: p[1] };
    },
    info: (k) => `shifts ${fibShifts(6, k.a, k.b).join(',')},... mod 26`,
    enc: (s, k) => { const f = fibShifts(s.length, k.a, k.b); return mapLetters(s, (i, x) => x + f[i]); },
    dec: (s, k) => { const f = fibShifts(s.length, k.a, k.b); return mapLetters(s, (i, x) => x - f[i]); },
  });
  stage('word_length_caesar', {
    name: 'Word-Length Caesar', accepts: 'words', emits: 'words',
    fields: [F.num('first', 'Shift of the first word (0-25)', 0, 25, 3), F.text('alternate', 'Alternate the direction word by word: yes or no', 'no')],
    random: () => ({ first: String(randInt(1, 25)), alternate: randChoice(['yes', 'no']) }),
    parse: (v) => ({ first: toInt(v.first, 'First shift', 0, 25), alternate: oneOf(v.alternate || 'no', 'Alternate', ['yes', 'no']) === 'yes' }),
    info: (k) => `first word +${k.first}, then the previous word's length${k.alternate ? ', direction alternating' : ''}`,
    enc: (s, k) => { const w = s.split(' ').filter(Boolean); return w.map((x, j) => { const sh = (j === 0 ? k.first : w[j - 1].length) * (k.alternate && j % 2 ? -1 : 1); return mapLetters(x, (i, c) => c + sh); }).join(' '); },
    dec: (s, k) => { const w = s.split(' ').filter(Boolean); return w.map((x, j) => { const sh = (j === 0 ? k.first : w[j - 1].length) * (k.alternate && j % 2 ? -1 : 1); return mapLetters(x, (i, c) => c - sh); }).join(' '); },
    ctNorm: wordsOf,
  });
  stage('otp_letters', {
    name: 'One-Time Pad', lp: true,
    fields: [F.area('pad', 'Pad: random letters, at least as long as the message')],
    random: (o) => ({ pad: randomLetters(Math.max(1, (o && o.ptLength) || 200)) }),
    parse: (v) => ({ pad: needWord(v.pad, 'Pad') }),
    info: (k) => `pad=${k.pad}`,
    enc: (s, k) => { if (k.pad.length < s.length) throw new Error('The pad is shorter than the message.'); return mapLetters(s, (i, x) => x + letterNum(k.pad[i])); },
    dec: (s, k) => { if (k.pad.length < s.length) throw new Error('The pad is shorter than the message.'); return mapLetters(s, (i, x) => x - letterNum(k.pad[i])); },
  });
  stage('otp_digits', {
    name: 'Digit One-Time Pad', accepts: 'text', emits: 'text',
    fields: [F.area('pad', 'Pad digits (added without carry), at least as long as the digit message')],
    random: (o) => ({ pad: Array.from({ length: 2 * Math.max(1, (o && o.ptLength) || 200) + 10 }, () => randInt(0, 9)).join('') }),
    parse: (v) => ({ pad: digitsOf(v.pad, 'Pad') }),
    info: (k) => `pad=${k.pad}`,
    enc: (s, k) => {
      const d = s.replace(/[^0-9]/g, '');
      if (k.pad.length < d.length) throw new Error('The pad is shorter than the message.');
      return (d.split('').map((x, i) => (+x + +k.pad[i]) % 10).join('').match(/.{1,5}/g) || []).join(' ');
    },
    dec: (s, k) => s.replace(/[^0-9]/g, '').split('').map((x, i) => (+x - +k.pad[i] + 10) % 10).join(''),
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
  });
  stage('delta', {
    name: 'Delta (Difference) Cipher', lp: true,
    fields: [F.num('seed', 'Shift for the first letter (0-25)', 0, 25, 0)],
    random: () => ({ seed: String(randInt(0, 25)) }),
    parse: (v) => ({ seed: toInt(v.seed, 'First shift', 0, 25) }),
    info: (k) => `C0 = P0 + ${k.seed}, Ci = Pi - P(i-1)`,
    enc: (s, k) => mapLetters(s, (i, x) => (i === 0 ? x + k.seed : x - letterNum(s[i - 1]))),
    dec: (s, k) => { let out = ''; for (let i = 0; i < s.length; i++) out += numLetter(i === 0 ? letterNum(s[0]) - k.seed : letterNum(s[i]) + letterNum(out[i - 1])); return out; },
  });
  stage('neighbour_sum', {
    name: 'Iterated Neighbour Sum', lp: true,
    fields: [F.num('rounds', 'Rounds (each adds the next letter to every letter but the last)', 1, 40, 3)],
    random: () => ({ rounds: String(randInt(1, 20)) }),
    parse: (v) => ({ rounds: toInt(v.rounds, 'Rounds', 1, 40) }),
    info: (k) => `${k.rounds} rounds of x[i] += x[i+1]`,
    enc: (s, k) => {
      let x = s.split('').map(letterNum);
      for (let r = 0; r < k.rounds; r++) x = x.map((v, i) => (i < x.length - 1 ? mod(v + x[i + 1], 26) : v));
      return x.map(numLetter).join('');
    },
    dec: (s, k) => {
      let x = s.split('').map(letterNum);
      for (let r = 0; r < k.rounds; r++) { for (let i = x.length - 2; i >= 0; i--) x[i] = mod(x[i] - x[i + 1], 26); }
      return x.map(numLetter).join('');
    },
  });

  // ======================================================================
  // POLYGRAPHIC / FRACTIONATION
  // ======================================================================
  const SQ25 = 'ABCDEFGHIKLMNOPQRSTUVWXYZ';
  const pairUp = (s) => { const t = jToI(s); return t.length % 2 ? t + 'X' : t; };
  stage('two_square', {
    name: 'Two-Square',
    fields: [F.text('keyword1', 'Left square keyword', 'e.g. EXAMPLE'), F.text('keyword2', 'Right square keyword', 'e.g. KEYWORD')],
    random: () => ({ keyword1: randomWord(5, 10), keyword2: randomWord(5, 10) }),
    parse: (v) => ({ k1: needWord(v.keyword1, 'Left keyword'), k2: needWord(v.keyword2, 'Right keyword'), left: squareSymbols(v.keyword1, 5), right: squareSymbols(v.keyword2, 5) }),
    info: (k) => `left=${k.left} right=${k.right} (horizontal)`,
    enc: (s, k) => {
      const t = pairUp(s);
      let out = '';
      for (let i = 0; i < t.length; i += 2) {
        const a = k.left.indexOf(t[i]), b = k.right.indexOf(t[i + 1]);
        out += k.right[Math.floor(a / 5) * 5 + (b % 5)] + k.left[Math.floor(b / 5) * 5 + (a % 5)];
      }
      return out;
    },
    dec: (s, k) => {
      let out = '';
      for (let i = 0; i + 1 < s.length; i += 2) {
        const x = k.right.indexOf(jToI(s[i])), y = k.left.indexOf(jToI(s[i + 1]));
        out += k.left[Math.floor(x / 5) * 5 + (y % 5)] + k.right[Math.floor(y / 5) * 5 + (x % 5)];
      }
      return out;
    },
  });
  stage('four_square', {
    name: 'Four-Square',
    fields: [F.text('keyword1', 'Upper-right square keyword', 'e.g. EXAMPLE'), F.text('keyword2', 'Lower-left square keyword', 'e.g. KEYWORD')],
    random: () => ({ keyword1: randomWord(5, 10), keyword2: randomWord(5, 10) }),
    parse: (v) => ({ ur: squareSymbols(needWord(v.keyword1, 'Upper-right keyword'), 5), ll: squareSymbols(needWord(v.keyword2, 'Lower-left keyword'), 5) }),
    info: (k) => `upper-right=${k.ur} lower-left=${k.ll}`,
    enc: (s, k) => {
      const t = pairUp(s);
      let out = '';
      for (let i = 0; i < t.length; i += 2) {
        const a = SQ25.indexOf(t[i]), b = SQ25.indexOf(t[i + 1]);
        out += k.ur[Math.floor(a / 5) * 5 + (b % 5)] + k.ll[Math.floor(b / 5) * 5 + (a % 5)];
      }
      return out;
    },
    dec: (s, k) => {
      let out = '';
      for (let i = 0; i + 1 < s.length; i += 2) {
        const x = k.ur.indexOf(jToI(s[i])), y = k.ll.indexOf(jToI(s[i + 1]));
        out += SQ25[Math.floor(x / 5) * 5 + (y % 5)] + SQ25[Math.floor(y / 5) * 5 + (x % 5)];
      }
      return out;
    },
  });
  // Homophonic Playfair, modelled on r/codes 1oj9v8i (u/5th_street, "New type
  // of encryption": "homophonic substitution and playfair style bigram
  // substitution ... can produce homophones of entire bigrams"). The Playfair
  // square is bigger than 5x5 (6x6, 7x7 or 8x8): it holds the 26 letters once
  // each plus extra cells, glyph tokens that are homophones of the common
  // letters (shared out by English frequency). Each plaintext letter takes one
  // of its cells (a seeded random choice, never its partner's cell), then the
  // ordinary Playfair rules act on the cells: same row -> one to the right,
  // same column -> one down, otherwise swap columns. So one plaintext bigram
  // has many ciphertext bigrams. A doubled letter that has only one cell is
  // written as the cell diagonally below-right, twice (ordinary Playfair never
  // gives two equal tokens, so this decrypts unambiguously). An odd length is
  // padded with X. The square is filled with the keyword's letters first, then
  // the other letters and the homophone glyphs in an order the keyword seeds.
  const HPF_SIZES = { '6x6': [6, 6], '7x7': [7, 7], '8x8': [8, 8] };
  function hpfSquare(keyword, sizeName) {
    const [R, C] = HPF_SIZES[sizeName];
    const count = {};
    ALPHABET.split('').forEach((ch) => { count[ch] = 1; });
    for (let e = 0; e < R * C - 26; e++) { // D'Hondt share of the extra cells
      let best = 'E', bestQ = -1;
      for (const ch of ALPHABET) { const q = ENGLISH_FREQ[ch] / (count[ch] + 1); if (q > bestQ) { bestQ = q; best = ch; } }
      count[best]++;
    }
    const rng = rngFor('HPF-GLYPHS', keyword + ':' + sizeName);
    const pool = GLYPH_POOL.slice();
    const tokens = []; // [token, letter]
    for (const ch of ALPHABET) {
      tokens.push([ch, ch]);
      for (let k = 1; k < count[ch]; k++) tokens.push([pool.splice(Math.floor(rng() * pool.length), 1)[0], ch]);
    }
    const kw = [];
    for (const ch of keyword) if (!kw.includes(ch)) kw.push(ch);
    const head = kw.map((ch) => tokens.find((t) => t[0] === ch));
    const rest = tokens.filter((t) => !kw.includes(t[0]));
    for (let i = rest.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [rest[i], rest[j]] = [rest[j], rest[i]]; }
    const cellList = head.concat(rest);
    const grid = cellList.map((t) => t[0]);
    const letter = cellList.map((t) => t[1]);
    const pos = {};
    grid.forEach((t, i) => { pos[t] = i; });
    const cells = {};
    letter.forEach((ch, i) => { (cells[ch] = cells[ch] || []).push(i); });
    return { R, C, grid, letter, pos, cells };
  }
  stage('homophonic_playfair', {
    name: 'Homophonic Playfair', emits: 'text',
    fields: [
      F.keyword('Keyword (fills the square first; also seeds the glyphs and their places)'),
      F.text('size', 'Square size: 6x6, 7x7 or 8x8 (26 letters + homophone cells)', '7x7'),
    ],
    random: () => ({ keyword: randomWord(5, 10), size: randChoice(Object.keys(HPF_SIZES)) }),
    parse: (v) => {
      const keyword = needWord(v.keyword, 'Keyword');
      const size = oneOf(v.size || '7x7', 'Square size', Object.keys(HPF_SIZES));
      return Object.assign({ keyword, size }, hpfSquare(keyword, size));
    },
    info: (k) => {
      const rows = [];
      for (let r = 0; r < k.R; r++) rows.push(k.grid.slice(r * k.C, r * k.C + k.C).join(''));
      const hom = ALPHABET.split('').filter((ch) => k.cells[ch].length > 1)
        .map((ch) => ch + '=' + k.cells[ch].map((i) => k.grid[i]).join(''));
      return `${k.size} keyword=${k.keyword} square=${rows.join('/')} homophones: ${hom.join(' ')}`;
    },
    enc: (s, k) => {
      const { R, C } = k;
      const t = s.length % 2 ? s + 'X' : s;
      const rng = rngFor('HPF-CHOICE', k.keyword + ':' + s);
      const out = [];
      for (let i = 0; i < t.length; i += 2) {
        const ca = k.cells[t[i]], cb = k.cells[t[i + 1]];
        const a = ca[Math.floor(rng() * ca.length)];
        const opts = cb.filter((c) => c !== a);
        if (!opts.length) {
          const d = ((Math.floor(a / C) + 1) % R) * C + ((a % C) + 1) % C;
          out.push(k.grid[d], k.grid[d]);
          continue;
        }
        const b = opts[Math.floor(rng() * opts.length)];
        const ra = Math.floor(a / C), xa = a % C, rb = Math.floor(b / C), xb = b % C;
        let x, y;
        if (ra === rb) { x = ra * C + (xa + 1) % C; y = rb * C + (xb + 1) % C; }
        else if (xa === xb) { x = ((ra + 1) % R) * C + xa; y = ((rb + 1) % R) * C + xb; }
        else { x = ra * C + xb; y = rb * C + xa; }
        out.push(k.grid[x], k.grid[y]);
      }
      return out.join(' ');
    },
    dec: (s, k) => {
      const { R, C } = k;
      const toks = squash(s).split(' ').filter(Boolean);
      let out = '';
      for (let i = 0; i + 1 < toks.length; i += 2) {
        const a = k.pos[toks[i]], b = k.pos[toks[i + 1]];
        if (a === undefined || b === undefined) { out += '??'; continue; }
        if (a === b) {
          const d = ((Math.floor(a / C) + R - 1) % R) * C + ((a % C) + C - 1) % C;
          out += k.letter[d] + k.letter[d];
          continue;
        }
        const ra = Math.floor(a / C), xa = a % C, rb = Math.floor(b / C), xb = b % C;
        let x, y;
        if (ra === rb) { x = ra * C + (xa + C - 1) % C; y = rb * C + (xb + C - 1) % C; }
        else if (xa === xb) { x = ((ra + R - 1) % R) * C + xa; y = ((rb + R - 1) % R) * C + xb; }
        else { x = ra * C + xb; y = rb * C + xa; }
        out += k.letter[x] + k.letter[y];
      }
      return out;
    },
    ctNorm: squash,
    ratio: 2,
  });
  // Fractionated Morse: Morse with x between letters, cut into trigrams of
  // . - x, each trigram one letter of a keyed alphabet.
  const FM_TRIGRAMS = (() => {
    const out = [];
    for (const a of '.-x') for (const b of '.-x') for (const c of '.-x') if (a + b + c !== 'xxx') out.push(a + b + c);
    return out;
  })();
  stage('fractionated_morse', {
    name: 'Fractionated Morse',
    fields: [F.keyword('Keyword (keys the trigram alphabet)')],
    random: () => ({ keyword: randomWord(5, 10) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, alphabet: keyedAlphabet26(keyword) }; },
    info: (k) => `keyword=${k.keyword} alphabet=${k.alphabet}`,
    enc: (s, k) => {
      let m = s.split('').map((ch) => MORSE[ch]).join('x');
      while (m.length % 3) m += 'x';
      return (m.match(/.{3}/g) || []).map((t) => k.alphabet[FM_TRIGRAMS.indexOf(t)]).join('');
    },
    dec: (s, k) => s.split('').map((ch) => FM_TRIGRAMS[k.alphabet.indexOf(ch)] || '').join('').replace(/x+$/, '').split(/x+/).filter(Boolean).map((t) => MORSE_REV[t] || '?').join(''),
    ratio: 1.2,
  });

  // ======================================================================
  // TRANSPOSITION
  // ======================================================================
  function transStage(id, spec) {
    const s = stage(id, Object.assign({ accepts: 'any', emits: 'same', lp: true }, spec));
    s.enc = (t, k) => { const a = Array.from(t); return permApply(a, s.perm(a.length, k)).join(''); };
    s.dec = (t, k) => { const a = Array.from(t); return permInvert(a, s.perm(a.length, k)).join(''); };
    return s;
  }
  const ROUTES = ['spiral', 'spiral-ccw', 'snake', 'columns', 'snake-columns', 'diagonal', 'columns-up-rtl'];
  function routeOrder(n, W, route) {
    const H = Math.max(1, Math.ceil(n / W));
    const cells = [];
    const push = (r, c) => cells.push(r * W + c);
    if (route === 'columns') { for (let c = 0; c < W; c++) for (let r = 0; r < H; r++) push(r, c); }
    else if (route === 'columns-up-rtl') { for (let c = W - 1; c >= 0; c--) for (let r = H - 1; r >= 0; r--) push(r, c); }
    else if (route === 'snake') { for (let r = 0; r < H; r++) for (let j = 0; j < W; j++) push(r, r % 2 ? W - 1 - j : j); }
    else if (route === 'snake-columns') { for (let c = 0; c < W; c++) for (let j = 0; j < H; j++) push(c % 2 ? H - 1 - j : j, c); }
    else if (route === 'diagonal') { for (let d = 0; d <= W + H - 2; d++) for (let r = 0; r < H; r++) { const c = d - r; if (c >= 0 && c < W) push(r, c); } }
    else {
      let top = 0, bottom = H - 1, left = 0, right = W - 1;
      const cw = route === 'spiral';
      while (top <= bottom && left <= right) {
        if (cw) {
          for (let c = left; c <= right; c++) push(top, c); top++;
          for (let r = top; r <= bottom; r++) push(r, right); right--;
          if (top <= bottom) { for (let c = right; c >= left; c--) push(bottom, c); bottom--; }
          if (left <= right) { for (let r = bottom; r >= top; r--) push(r, left); left++; }
        } else {
          for (let r = top; r <= bottom; r++) push(r, left); left++;
          for (let c = left; c <= right; c++) push(bottom, c); bottom--;
          if (left <= right) { for (let r = bottom; r >= top; r--) push(r, right); right--; }
          if (top <= bottom) { for (let c = right; c >= left; c--) push(top, c); top++; }
        }
      }
    }
    return cells.filter((x) => x < n);
  }
  transStage('route', {
    name: 'Route Transposition',
    fields: [F.num('width', 'Grid width (the text is written in rows this wide)', 2, 60, 6), F.text('route', `Reading route: ${ROUTES.join(', ')}`, 'spiral')],
    random: () => ({ width: String(randInt(4, 12)), route: randChoice(ROUTES) }),
    parse: (v) => ({ width: toInt(v.width, 'Width', 2, 60), route: oneOf(v.route, 'Route', ROUTES) }),
    info: (k) => `width=${k.width} route=${k.route}`,
    perm: (n, k) => routeOrder(n, k.width, k.route),
  });
  transStage('scytale_text', {
    name: 'Scytale',
    fields: [F.num('rows', 'Rows (letters around the rod)', 2, 40, 3)],
    random: () => ({ rows: String(randInt(2, 8)) }),
    parse: (v) => ({ rows: toInt(v.rows, 'Rows', 2, 40) }),
    info: (k) => `rows=${k.rows}`,
    perm: (n, k) => routeOrder(n, Math.max(1, Math.ceil(n / k.rows)), 'columns'),
  });
  transStage('rail_text', {
    name: 'Rail Fence',
    fields: [F.num('rails', 'Rails', 2, 12, 3)],
    random: () => ({ rails: String(randInt(2, 6)) }),
    parse: (v) => ({ rails: toInt(v.rails, 'Rails', 2, 12) }),
    info: (k) => `rails=${k.rails}`,
    perm: (n, k) => {
      const cyc = 2 * k.rails - 2;
      const railOf = (i) => { const p = i % cyc; return p < k.rails ? p : cyc - p; };
      return Array.from({ length: n }, (_, i) => i).sort((a, b) => railOf(a) - railOf(b) || a - b);
    },
  });
  // Z340-style diagonal: the plaintext is laid along a "down 1, right 2" walk
  // through rows x cols blocks (wrapping); the ciphertext is read in rows.
  function knightWalk(rows, cols, down, right) {
    const walk = [];
    const seen = new Set();
    let r = 0, c = 0;
    for (let i = 0; i < rows * cols; i++) {
      const cell = r * cols + c;
      if (seen.has(cell)) return null;
      seen.add(cell);
      walk.push(cell);
      r = (r + down) % rows; c = (c + right) % cols;
    }
    return walk;
  }
  function knightPerm(n, k) {
    const B = k.rows * k.cols;
    const rowMajor = Array.from({ length: B }, (_, i) => i);
    const perm = [];
    for (let base = 0; base < n; base += B) {
      const m = Math.min(B, n - base);
      placementPerm(k.walk, rowMajor, m).forEach((p) => perm.push(base + p));
    }
    return perm;
  }
  const knightFields = [F.num('rows', 'Block rows', 2, 40, 9), F.num('cols', 'Block columns', 2, 40, 17), F.num('down', 'Rows down per step', 1, 39, 1), F.num('right', 'Columns right per step', 1, 39, 2)];
  function knightRandom() {
    if (Math.random() < 0.6) return { rows: '9', cols: '17', down: '1', right: '2' };
    for (;;) {
      const v = { rows: String(randInt(4, 12)), cols: String(randInt(5, 20)), down: '1', right: String(randInt(2, 3)) };
      if (knightWalk(+v.rows, +v.cols, 1, +v.right)) return v;
    }
  }
  function knightParse(v) {
    const k = { rows: toInt(v.rows, 'Rows', 2, 40), cols: toInt(v.cols, 'Columns', 2, 40), down: toInt(v.down, 'Down', 1, 39), right: toInt(v.right, 'Right', 1, 39) };
    k.walk = knightWalk(k.rows, k.cols, k.down, k.right);
    if (!k.walk) throw new Error('That step does not visit every cell of the block; try other numbers.');
    return k;
  }
  transStage('knight_diagonal', {
    name: 'Diagonal (Knight-Move) Transposition',
    fields: knightFields, random: knightRandom, parse: knightParse,
    info: (k) => `${k.rows}x${k.cols} blocks, step down ${k.down} right ${k.right}`,
    perm: knightPerm,
  });
  // Turning grille: an N x N card with N^2/4 holes, turned clockwise 3 times.
  function grilleOrder(N, spec) {
    const h = N / 2;
    const rot = (cell, t) => { let r = Math.floor(cell / N), c = cell % N; for (let i = 0; i < t; i++) [r, c] = [c, N - 1 - r]; return r * N + c; };
    const order = [];
    for (let t = 0; t < 4; t++) {
      const holes = [];
      for (let q = 0; q < h * h; q++) holes.push(rot(Math.floor(q / h) * N + (q % h), spec[q] + t));
      holes.sort((a, b) => a - b).forEach((c) => order.push(c));
    }
    return order;
  }
  transStage('turning_grille', {
    name: 'Turning Grille',
    fields: [F.num('size', 'Grille size N (even, 4-12)', 4, 12, 6), F.text('holes', 'Hole turns: (N/2)^2 digits 0-3, one per top-left-quarter cell', 'e.g. 012301230')],
    random: () => { const N = randChoice([4, 6, 6, 8, 8, 10]); return { size: String(N), holes: Array.from({ length: (N / 2) * (N / 2) }, () => randInt(0, 3)).join('') }; },
    parse: (v) => {
      const N = toInt(v.size, 'Size', 4, 12);
      if (N % 2) throw new Error('The grille size must be even.');
      const spec = String(v.holes || '').replace(/[^0-3]/g, '').split('').map(Number);
      if (spec.length !== (N / 2) * (N / 2)) throw new Error(`Give ${(N / 2) * (N / 2)} hole digits (0-3).`);
      return { size: N, spec, order: grilleOrder(N, spec) };
    },
    info: (k) => `${k.size}x${k.size} holes=${k.spec.join('')} (clockwise turns)`,
    perm: (n, k) => {
      const B = k.size * k.size;
      const rowMajor = Array.from({ length: B }, (_, i) => i);
      const perm = [];
      for (let base = 0; base < n; base += B) placementPerm(k.order, rowMajor, Math.min(B, n - base)).forEach((p) => perm.push(base + p));
      return perm;
    },
  });
  // Rasterschlüssel 44 style: a grid with blocked cells; written in rows into
  // the open cells from a start cell, read down the columns in key order.
  function rasterGrid(seed, W, H) {
    const rng = rngFor('RASTER', seed);
    const open = [];
    for (let r = 0; r < H; r++) {
      const blocked = new Set(shuffled(Array.from({ length: W }, (_, i) => i), rng).slice(0, Math.floor(W * 0.4)));
      for (let c = 0; c < W; c++) if (!blocked.has(c)) open.push(r * W + c);
    }
    const colOrder = shuffled(Array.from({ length: W }, (_, i) => i), rng);
    return { open, colOrder };
  }
  transStage('raster_grille', {
    name: 'Raster Grille (RS44 style)',
    fields: [F.keyword('Seed word (blocked cells and column order)'), F.num('width', 'Columns', 5, 30, 25), F.num('height', 'Rows', 2, 60, 24), F.num('start', 'Start at open cell number (0 = first)', 0, 1000, 0)],
    random: (o) => {
      const W = randChoice([10, 15, 20, 25]);
      const perRow = W - Math.floor(W * 0.4);
      const H = Math.ceil(((o && o.ptLength) || 100) / perRow) + randInt(1, 4);
      return { keyword: randomWord(5, 9), width: String(W), height: String(H), start: String(randInt(0, perRow * H - 1)) };
    },
    parse: (v) => {
      const keyword = needWord(v.keyword, 'Seed word');
      const W = toInt(v.width, 'Columns', 5, 30), H = toInt(v.height, 'Rows', 2, 60);
      const g = rasterGrid(keyword, W, H);
      const start = toInt(v.start || '0', 'Start', 0, 1000) % g.open.length;
      return { keyword, W, H, start, write: g.open.slice(start).concat(g.open.slice(0, start)), colOrder: g.colOrder };
    },
    info: (k) => `seed=${k.keyword} ${k.W}x${k.H} start=${k.start} columns=${k.colOrder.map((c) => c + 1).join(',')}`,
    perm: (n, k) => {
      if (n > k.write.length) throw new Error(`The grid holds only ${k.write.length} letters.`);
      const read = [];
      k.colOrder.forEach((c) => { for (let r = 0; r < k.H; r++) read.push(r * k.W + c); });
      return placementPerm(k.write, read, n);
    },
  });
  // AMSCO: cells alternately hold 1 and 2 letters; columns read in key order.
  function amscoPerm(n, k) {
    const cols = k.order.length;
    const cells = [];
    let p = 0;
    for (let t = 0; p < n; t++) {
      const size = Math.min(n - p, (t % 2 === 0) === (k.start === 1) ? 1 : 2);
      cells.push({ col: t % cols, idx: Array.from({ length: size }, (_, j) => p + j) });
      p += size;
    }
    const perm = [];
    k.order.forEach((c) => cells.filter((x) => x.col === c).forEach((x) => x.idx.forEach((i) => perm.push(i))));
    return perm;
  }
  transStage('amsco', {
    name: 'AMSCO',
    fields: [F.keyword('Keyword (column order)'), F.num('start', 'First cell holds 1 or 2 letters', 1, 2, 1)],
    random: () => ({ keyword: pickDistinctLetterWord(4, 8), start: String(randInt(1, 2)) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, start: toInt(v.start || '1', 'First cell', 1, 2), order: orderFromRanks(keywordColumnRanks(keyword)) }; },
    info: (k) => `keyword=${k.keyword} first cell=${k.start}`,
    perm: amscoPerm,
  });
  // Cadenus (ACA): 25 rows x key-length columns; columns sorted by key letter,
  // each rotated up by its key letter's place in A-Z without W (W counts as V).
  const CAD25 = 'ABCDEFGHIJKLMNOPQRSTUVXYZ';
  function cadenusPerm(k) {
    const w = k.keyword.length;
    const perm = new Array(25 * w);
    for (let j = 0; j < w; j++) {
      const c = k.order[j];
      const sh = CAD25.indexOf(k.keyword[c] === 'W' ? 'V' : k.keyword[c]);
      for (let r = 0; r < 25; r++) perm[r * w + j] = ((r + sh) % 25) * w + c;
    }
    return perm;
  }
  stage('cadenus', {
    name: 'Cadenus',
    fields: [F.keyword('Keyword (its length = message length / 25; the message is padded with X)')],
    random: (o) => {
      const w = Math.max(1, Math.ceil(((o && o.ptLength) || 100) / 25));
      return { keyword: w === 1 ? ALPHABET[randInt(0, 25)] : pickDictionaryWord(w, w).slice(0, w) };
    },
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, order: orderFromRanks(keywordColumnRanks(keyword)) }; },
    info: (k) => `keyword=${k.keyword} (${25 * k.keyword.length} letters)`,
    enc: (s, k) => {
      const len = 25 * k.keyword.length;
      if (s.length > len) throw new Error(`A ${k.keyword.length}-letter keyword holds at most ${len} letters.`);
      return permApply((s + 'X'.repeat(len - s.length)).split(''), cadenusPerm(k)).join('');
    },
    dec: (s, k) => {
      if (s.length !== 25 * k.keyword.length) throw new Error(`Cadenus ciphertext must be ${25 * k.keyword.length} letters for this keyword.`);
      return permInvert(s.split(''), cadenusPerm(k)).join('');
    },
    ratio: 1.1,
  });
  stage('reverse', {
    name: 'Reversed', accepts: 'any', emits: 'same', lp: true,
    info: () => 'whole text backwards',
    enc: (s) => Array.from(s).reverse().join(''),
    dec: (s) => Array.from(s).reverse().join(''),
  });
  stage('reverse_words', {
    name: 'Reversed Words', accepts: 'words', emits: 'words',
    info: () => 'each word backwards, word order kept',
    enc: (s) => s.split(' ').map((w) => w.split('').reverse().join('')).join(' '),
    dec: (s) => wordsOf(s).split(' ').map((w) => w.split('').reverse().join('')).join(' '),
    ctNorm: wordsOf,
  });
  function faroPerm(n, kind) {
    const h = kind === 'out' ? Math.ceil(n / 2) : Math.floor(n / 2);
    const A = Array.from({ length: h }, (_, i) => i), B = Array.from({ length: n - h }, (_, i) => h + i);
    const out = [];
    const [first, second] = kind === 'out' ? [A, B] : [B, A];
    for (let i = 0; out.length < n; i++) { if (i < first.length) out.push(first[i]); if (i < second.length) out.push(second[i]); }
    return out;
  }
  transStage('faro', {
    name: 'Faro Shuffle',
    fields: [F.num('times', 'Number of perfect shuffles', 1, 20, 1), F.text('kind', 'out (first half leads) or in (second half leads)', 'out')],
    random: () => ({ times: String(randInt(1, 5)), kind: randChoice(['out', 'in']) }),
    parse: (v) => ({ times: toInt(v.times, 'Shuffles', 1, 20), kind: oneOf(v.kind || 'out', 'Kind', ['out', 'in']) }),
    info: (k) => `${k.times} ${k.kind}-shuffle${k.times > 1 ? 's' : ''}`,
    perm: (n, k) => { const p = faroPerm(n, k.kind); let idx = Array.from({ length: n }, (_, i) => i); for (let t = 0; t < k.times; t++) idx = permApply(idx, p); return idx; },
  });
  transStage('pair_swap', {
    name: 'Adjacent Pair Swap',
    info: () => 'letters 1-2, 3-4, ... swapped',
    perm: (n) => Array.from({ length: n }, (_, j) => ((j ^ 1) < n ? j ^ 1 : j)),
  });
  transStage('josephus', {
    name: 'Josephus Transposition',
    fields: [F.num('step', 'Count (every k-th remaining letter is taken)', 2, 40, 3)],
    random: () => ({ step: String(randInt(2, 12)) }),
    parse: (v) => ({ step: toInt(v.step, 'Count', 2, 40) }),
    info: (k) => `count ${k.step}`,
    perm: (n, k) => { const ring = Array.from({ length: n }, (_, i) => i); const out = []; let i = 0; while (ring.length) { i = (i + k.step - 1) % ring.length; out.push(ring.splice(i, 1)[0]); } return out; },
  });
  stage('word_columnar', {
    name: 'Per-Word Columnar', accepts: 'words', emits: 'words',
    fields: [F.keyword('Keyword (each word is written under it and read off by columns)')],
    random: () => ({ keyword: pickDistinctLetterWord(3, 6) }),
    parse: (v) => { const keyword = needWord(v.keyword, 'Keyword'); return { keyword, order: orderFromRanks(keywordColumnRanks(keyword)) }; },
    info: (k) => `keyword=${k.keyword}`,
    enc: (s, k) => s.split(' ').map((w) => columnarEncryptRaw(w, k.order)).join(' '),
    dec: (s, k) => wordsOf(s).split(' ').map((w) => columnarDecryptRaw(w, k.order)).join(' '),
    ctNorm: wordsOf,
  });

  // ======================================================================
  // TEXT STEGANOGRAPHY / NULLS
  // ======================================================================
  stage('null_nth', {
    name: 'Null Cipher (every n-th letter)',
    fields: [F.num('n', 'Block length n (the message letter + n-1 nulls)', 2, 12, 4), F.num('pos', 'Message letter\'s place in each block (1-n)', 1, 12, 1)],
    random: () => { const n = randInt(2, 6); return { n: String(n), pos: String(randInt(1, n)) }; },
    parse: (v) => {
      const n = toInt(v.n, 'Block length', 2, 12);
      return { n, pos: toInt(v.pos, 'Place', 1, n) };
    },
    info: (k) => `every ${k.n} letters, message letter at ${k.pos}`,
    enc: (s, k) => s.split('').map((ch) => { let b = ''; for (let j = 1; j <= k.n; j++) b += j === k.pos ? ch : englishLetter(); return b; }).join(''),
    dec: (s, k) => s.split('').filter((ch, i) => i % k.n === k.pos - 1).join(''),
    ratio: 4,
  });
  // Cover words whose p-th letter spells the message (p = 1: an acrostic).
  const coverIndex = {};
  function coverWords(p) {
    if (coverIndex[p]) return coverIndex[p];
    const idx = {};
    for (const w of (global.CIPHERGEN_DICTIONARY_TOP80 || []).slice(0, 40000)) {
      if (w.length < Math.max(3, p) || w.length > 9) continue;
      const ch = w[p - 1];
      (idx[ch] = idx[ch] || []).push(w);
    }
    return (coverIndex[p] = idx);
  }
  stage('word_null', {
    name: 'Null Cipher (letters of cover words)', emits: 'text',
    fields: [F.num('pos', 'Which letter of each cover word carries the message (1 = first: an acrostic)', 1, 3, 1)],
    random: () => ({ pos: String(Math.random() < 0.6 ? 1 : randInt(2, 3)) }),
    parse: (v) => ({ pos: toInt(v.pos || '1', 'Letter place', 1, 3) }),
    info: (k) => `letter ${k.pos} of each cover word`,
    enc: (s, k) => s.split('').map((ch) => {
      const list = coverWords(k.pos)[ch];
      if (list && list.length) return randChoice(list).toLowerCase();
      return (randomLetters(k.pos - 1) + ch + randomLetters(1)).toLowerCase();
    }).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((w) => (w[k.pos - 1] || '?').toUpperCase()).join(''),
    ctNorm: squash,
    ratio: 7,
  });
  // Dummy (null) groups: the letters are sent in fixed-size groups and whole
  // groups of filler letters are slipped in at agreed group numbers ("group
  // five is a dummy ... five and ten dummies", Sebastian, 1968). A dummy
  // position past the end of the message is skipped.
  stage('dummy_groups', {
    name: 'Dummy Groups', emits: 'text',
    fields: [F.num('size', 'Group size', 2, 10, 5), F.text('positions', 'Group numbers that are dummies (comma list, counted in the sent message)', 'e.g. 5,10')],
    random: () => {
      const n = randInt(1, 3); const set = new Set();
      while (set.size < n) set.add(randInt(1, 12));
      return { size: '5', positions: Array.from(set).sort((a, b) => a - b).join(',') };
    },
    parse: (v) => {
      const size = toInt(v.size || '5', 'Group size', 2, 10);
      const positions = Array.from(new Set(String(v.positions == null ? '' : v.positions).split(/[^0-9]+/).filter(Boolean)
        .map((x) => toInt(x, 'Dummy group number', 1, 999)))).sort((a, b) => a - b);
      if (!positions.length) throw new Error('Give at least one dummy group number.');
      return { size, positions };
    },
    info: (k) => `groups of ${k.size}, dummies at ${k.positions.join(',')}`,
    enc: (s, k) => {
      const groups = [];
      for (let i = 0; i < s.length; i += k.size) groups.push(s.slice(i, i + k.size));
      for (const p of k.positions) {
        if (p > groups.length + 1) break;
        let g = ''; for (let j = 0; j < k.size; j++) g += englishLetter();
        groups.splice(p - 1, 0, g);
      }
      return groups.join(' ');
    },
    dec: (s, k) => {
      const groups = squash(s).split(' ').filter(Boolean);
      for (const p of k.positions.slice().reverse()) if (p <= groups.length) groups.splice(p - 1, 1);
      return onlyLetters(groups.join(''));
    },
    ctNorm: squash,
    ratio: 1.3,
  });
  // Bacon in letter case: A-Z and space as 5-bit codes, each bit carried by
  // the case of one letter of random cover words (capital = 1); code 27 ends it.
  stage('bacon_case', {
    name: 'Bacon in Letter Case', accepts: 'words', emits: 'text',
    info: () => 'capital letter = 1, small = 0; A=00000 ... Z=11001, space=11010, end=11011',
    enc: (s) => {
      const codes = Array.from(s).map((ch) => (ch === ' ' ? 26 : letterNum(ch))).concat([27]);
      const bits = codes.map((c) => c.toString(2).padStart(5, '0')).join('');
      const words = [];
      let p = 0;
      while (p < bits.length) {
        const w = pickDictionaryWord(3, 9).toLowerCase();
        let out = '';
        for (const ch of w) out += p < bits.length ? (bits[p++] === '1' ? ch.toUpperCase() : ch) : ch;
        words.push(out);
      }
      return words.join(' ');
    },
    dec: (s) => {
      const bits = Array.from(s).filter((ch) => /[A-Za-z]/.test(ch)).map((ch) => (ch <= 'Z' ? '1' : '0')).join('');
      let out = '';
      for (let i = 0; i + 5 <= bits.length; i += 5) {
        const c = parseInt(bits.substr(i, 5), 2);
        if (c === 27) break;
        out += c === 26 ? ' ' : c < 26 ? ALPHABET[c] : '?';
      }
      return squash(out);
    },
    ctNorm: trimText,
    ratio: 6,
  });

  // ======================================================================
  // STANDALONE TYPES
  // ======================================================================
  const S = standalone;
  S('caesar', { id: 'coll_caesar', label: 'Caesar Shift', types: ['caesar-shift'], hint: 'Every letter moves the same number of places along the alphabet (ROT13 is shift 13).' });
  S('atbash', { id: 'coll_atbash', label: 'Atbash', types: ['atbash'], hint: 'The alphabet reversed: A<->Z, B<->Y, ... No key.' });
  S('affine', { id: 'coll_affine', label: 'Affine', types: ['affine'], hint: 'C = a*P + b (mod 26), with a coprime to 26.' });
  S('keyword_sub', { id: 'coll_keyword_substitution', label: 'Keyword Substitution', types: ['keyword-alphabet', 'simple-substitution'], hint: 'Simple substitution whose cipher alphabet is a keyword (repeats dropped) followed by the rest of A-Z, as in most hand-made cryptograms.' });
  S('rot47', { id: 'coll_rot47', label: 'ROT47', types: ['rot47'], hint: 'Every printable ASCII character (33-126) moves 47 places; capitals become small letters and punctuation. Word spaces are kept.' });
  S('pigpen', { id: 'coll_pigpen', label: 'Pigpen (transcribed)', types: ['pigpen'], hint: 'Pigpen written as characters: the grid cell shapes (⌟ ⊔ ⌞ ⊐ □ ⊏ ⌝ ⊓ ⌜), the same with a dot (•), and the X shapes (∨ > < ∧). A keyword reorders which letter sits in which cell.' });
  S('glyph_tokens', { id: 'coll_symbol_alphabet', label: 'Symbol Alphabet (glyph tokens)', types: ['symbol-alphabet', 'lookalike-glyphs', 'simple-substitution'], hint: 'A home-made symbol alphabet as typed glyphs: every letter has its own 1-3 character token (random symbols, or characters that look like the letter), tokens separated by spaces and word breaks dropped. A custom A=tok table can be pasted instead.' });
  S('glyph_two_variants', { id: 'coll_symbol_alphabet_two_variants', label: 'Symbol Alphabet, Two Variants per Letter', types: ['symbol-alphabet', 'homophonic-substitution'], hint: 'A home-made symbol alphabet in which every letter has two different glyphs, used in turn (or at random) so that repeated letters look different: homophonic substitution with exactly two homophones per letter, transcribed as space-separated glyph tokens. Modelled on the r/codes 1yvt8kq videogame constellation code, whose maker says each letter has 2 variations. A custom A=tok1/tok2 table can be pasted instead.' });
  S('glyph_marked_homophones', { id: 'coll_symbol_alphabet_marked_homophones', label: 'Symbol Alphabet, Decorated Homophones (frequency-scaled)', types: ['symbol-alphabet', 'homophonic-substitution', 'lookalike-glyphs'], hint: 'A hand-drawn homophonic alphabet: common letters get more glyphs (E 6, T A O 4, I N S H R 3, D L C U M W F 2, the rest 1: 57 in all), each a letter-like base shape, often a different letter, with a dot, circumflex, underline or diaeresis, or none. Each letter picks one of its glyphs at random or in turn. Transcribed as space-separated tokens. Modelled on the r/Decoders 1yt4yln Christmas-present safe riddle (u/YourOn1yFriend): 133 glyphs of 61 kinds, with E written as Δ î g A ɦ u â. A custom A=tok1/tok2/... table with any number of tokens per letter can be pasted instead.' });
  S('upside_down', { id: 'coll_upside_down', label: 'Upside-Down Letters', types: ['lookalike-glyphs', 'reversal'], hint: 'The message turned 180 degrees: read backwards, each capital replaced by its rotated look-alike (∀ ᗺ Ɔ ᗡ Ǝ ...).' });
  S('script', { id: 'coll_script_transliteration', label: 'Script Transliteration', types: ['script-transliteration'], hint: 'English written letter for letter in Greek, Cyrillic or Elder Futhark runes (one fixed sign per Latin letter); word spaces kept.' });
  S('wingdings', { id: 'coll_wingdings', label: 'Wingdings Font', types: ['font-substitution'], hint: 'Capital letters typed in the Wingdings font: A=✌ B=👌 C=👍 ... Z=☪.' });
  S('fancy_font', { id: 'coll_fancy_text_font', label: 'Fancy-Text Unicode Font (Yi, math bold ..., optional zalgo)', types: ['font-substitution', 'lookalike-glyphs'], hint: 'Letters swapped for look-alike Unicode characters the way fancy-text generators do it: Yi syllables (ꅐꁝꋬꋪꀘꇙ = WHARKS), mathematical bold, script, fraktur or double-struck, circled, fullwidth, small capitals. Optional zalgo: each letter also gets a fixed stack of combining marks. Word spaces kept.' });
  S('homophonic_cyclic', { id: 'coll_homophonic_cyclic', label: 'Homophonic Substitution (Cyclic Homophones)', types: ['homophonic-substitution'], hint: 'Like Homophonic Substitution (2-digit codes, more codes for common letters), but each letter\'s codes are used in strict rotation, as in the Zodiac Z408 and Z340 ciphers.', rtNorm: (p) => p });
  S('nomenclator', { id: 'coll_nomenclator', label: 'Nomenclator', types: ['nomenclator', 'codebook'], hint: 'A historic-style nomenclator: 3-figure codes for each letter and for the 150 commonest words; other words are spelled out letter by letter.', rtNorm: onlyLetters });
  S('syllabary', { id: 'coll_syllable_substitution', label: 'Syllable Substitution', types: ['syllabic-substitution'], hint: '2-digit codes for 10 common trigrams (THE, AND, ING ...), 40 common digraphs (TH, HE, IN ...) and the 26 letters, matched longest first.' });
  S('vowel_cipher', { id: 'coll_vowel_cipher', label: 'Vowel Cipher', types: ['vowel-consonant-code'], hint: 'Each letter is written as its nearest vowel at or before it, coded by a 5-letter keyword (keyword VOWEL: V=A, O=E, W=I, E=O, L=U), plus a count: H = E+3 = O4.' });
  S('codepoint_shift', { id: 'coll_codepoint_shift', label: 'Code-Point Shift', types: ['unicode-encoding'], hint: 'Each letter\'s Unicode code point is moved by a fixed amount, so English turns into Cyrillic, Armenian, CJK ... look-alike text.' });
  S('a1z26', { id: 'coll_a1z26', label: 'A1Z26 (Letter Numbers)', types: ['a1z26'], hint: 'Letters as their numbers in an alphabet (A=1 ... Z=26), optionally a keyed alphabet or another first number, in one of five layouts (the "run" layout drops the word breaks; "zero" puts a 0 between words).', rtNorm: onlyLetters });
  S('polybius', { id: 'coll_polybius', label: 'Polybius Square', types: ['polybius-square'], hint: 'Each letter becomes its row and column label in a 5x5 (I/J together) or 6x6 (letters and digits) square.', rtNorm: jToI });
  S('tap_code', { id: 'coll_tap_code', label: 'Tap Code', types: ['tap-code'], hint: 'The prison knock code: dots for the row, then dots for the column, in a 5x5 square where K is sent as C.', rtNorm: (p) => p.replace(/K/g, 'C') });
  S('nihilist', { id: 'coll_nihilist', label: 'Nihilist Cipher', types: ['nihilist', 'polybius-square'], hint: 'Polybius coordinates (as 2-digit numbers) plus the coordinates of a repeating key word.', rtNorm: jToI });
  S('checkerboard', { id: 'coll_straddling_checkerboard', label: 'Straddling Checkerboard', types: ['straddling-checkerboard'], hint: 'The eight letters of ESTONIAR get one digit; the other letters get two, led by one of the two blank top-row columns.' });
  S('keypad_multitap', { id: 'coll_keypad_multitap', label: 'Phone Keypad (Multi-tap)', types: ['phone-keypad'], hint: 'Old phone texting: a key pressed once, twice, ... (C = 222), 0 between words.' });
  S('keypad_position', { id: 'coll_keypad_position', label: 'Phone Keypad (Key + Position)', types: ['phone-keypad'], hint: 'Each letter is its phone key and its place on that key (C = 23, S = 74).' });
  S('keyboard_shift', { id: 'coll_keyboard_shift', label: 'Keyboard Shift', types: ['keyboard-cipher'], hint: 'Each letter is replaced by the key 1-3 places to its right (or left) on its QWERTY row, wrapping around.' });
  S('keyboard_coords', { id: 'coll_keyboard_coordinates', label: 'Keyboard Coordinates', types: ['keyboard-cipher'], hint: 'Each letter is its QWERTY row (1-3) and column (1-9, 0 for the tenth key).' });
  S('jis_kana_keyboard', { id: 'coll_jis_kana_keyboard', label: 'JIS Kana Keyboard', types: ['keyboard-cipher'], hint: 'Each letter is the kana printed on its key on a Japanese (JIS) keyboard, as typed with kana input on: A=ち B=こ C=そ ... Z=つ.' });
  S('pager_code', { id: 'coll_pager_code', label: 'Pocket-Bell Pager Code', types: ['polybius-square', 'phone-keypad'], hint: 'Japanese pager (pocket bell) two-digit code, Latin part: row 1-6 then column 6, 7, 8, 9, 0, so A=16 B=17 ... E=10, F=26 ... Z=66.' });
  S('base_n', { id: 'coll_base_n_letters', label: 'Base-N Letter Code', types: ['base-conversion', 'ternary-code', 'other-encoding'], hint: 'Letter numbers in base 2-36 with any digit symbols: ternary tiles (base 3), DNA letters (base 4, ACGT), the letters of a keyword as base-8 digits ...' });
  S('word_numbers', { id: 'coll_word_base27', label: 'Words as Base-27 Numbers', types: ['base-conversion'], hint: 'Each word is read as one base-27 numeral (A=1 ... Z=26) and written as a number in base 10 (or another base).' });
  S('book_cipher', { id: 'coll_book_cipher', label: 'Book Cipher', types: ['book-cipher'], hint: 'Each letter is the number of a word in a key text that starts with it (chosen at random among them, as in the Beale ciphers); a letter that starts no word is given as word.letter. The random key text is a passage from the corpora.' });
  S('greek_book_cipher', { id: 'coll_greek_book_cipher', label: 'Greek-Lettered Book Cipher', types: ['book-cipher'], hint: 'A book cipher in Homeric citation style: the key text is cut into 24 books lettered Α-Ω (as the Iliad is cited, Σ 11 = book 18, line 11), and each letter is book letter + number of a word in that book that starts with it, chosen at random (book letter + word.letter when no word starts with it). Tokens are joined alternately by / and |, as in r/ciphers 1yu7244. The random key text is a 2,400-word passage from the corpora.' });
  S('one_part_code', { id: 'coll_one_part_code', label: 'One-Part Code', types: ['codebook'], hint: 'An alphabetical code book of 3,000 words and the 26 letters: code numbers rise with the alphabet (5-figure groups with random gaps); words not in the book are spelled out.', rtNorm: onlyLetters });
  S('letter_times_position', { id: 'coll_letter_times_position', label: 'Letter x Position', types: ['letter-arithmetic'], hint: 'Each letter\'s number (A=1) multiplied by its position in the message.' });
  S('morse', { id: 'coll_morse', label: 'Morse Code', types: ['morse-code'], hint: 'International Morse, letters separated by spaces and words by /, optionally with other dot and dash symbols (0/1, •/—, ...).' });
  S('bacon', { id: 'coll_bacon', label: 'Bacon Cipher', types: ['bacon-cipher'], hint: 'Each letter as five A/B symbols (24-letter version: I=J, U=V).', rtNorm: (p) => p.replace(/J/g, 'I').replace(/V/g, 'U') });
  S('ascii_bin', { id: 'coll_ascii_binary', label: 'ASCII Binary', types: ['binary-ascii'], hint: 'The text\'s UTF-8 bytes as 8-bit binary.' });
  S('ascii_oct', { id: 'coll_ascii_octal', label: 'ASCII Octal', types: ['base-conversion', 'decimal-ascii'], hint: 'The text\'s UTF-8 bytes as 3-digit octal numbers.' });
  S('ascii_dec', { id: 'coll_ascii_decimal', label: 'ASCII Decimal', types: ['decimal-ascii'], hint: 'The text\'s character codes as decimal numbers.' });
  S('ascii_hex', { id: 'coll_ascii_hex', label: 'ASCII Hex', types: ['hex-ascii'], hint: 'The text\'s UTF-8 bytes as hexadecimal.' });
  S('base64', { id: 'coll_base64', label: 'Base64', types: ['base64-family'], hint: 'Base64 of the text\'s UTF-8 bytes, with the standard alphabet or a custom one (digits first, keyed ...).' });
  S('base32', { id: 'coll_base32', label: 'Base32', types: ['base64-family'], hint: 'RFC 4648 Base32 of the text\'s UTF-8 bytes.' });
  S('baudot', { id: 'coll_baudot', label: 'Baudot (ITA2)', types: ['baudot-ita2'], hint: 'The 5-bit ITA2 teleprinter code (letters shift), one group per letter or space.' });
  S('braille', { id: 'coll_braille', label: 'Braille', types: ['braille'], hint: 'Grade 1 Braille letters as Unicode Braille cells.' });
  S('semaphore', { id: 'coll_semaphore', label: 'Flag Semaphore', types: ['semaphore-signals'], hint: 'Each letter as the two flag-arm directions of semaphore, drawn as arrows.' });
  S('seven_segment', { id: 'coll_seven_segment', label: 'Seven-Segment Display Code', types: ['new:seven-segment-code', 'symbol-alphabet', 'invented-script'], hint: 'Each letter as a calculator-display character, written as its segment set (decimal bitmask a=1 ... g=64 as on dCode, hex, or segment letters), 0 = blank cell between words. Shapes: common display letters, the Ukaliq conscript\'s letters a-z, or 26 random patterns from a seed word (a substitution into segment shapes, the hypothesis tested on the r/codes 1g2j6zc Seattle sticker).' });
  S('gronsfeld', { id: 'coll_gronsfeld', label: 'Gronsfeld', types: ['gronsfeld'], hint: 'Vigenère with a key of digits: each digit is the shift for its letter.' });
  S('gronsfeld_keyed', { id: 'coll_gronsfeld_keyed', label: 'Keyed Gronsfeld (Cipher Wheel)', types: ['new:cipher-wheel', 'gronsfeld', 'keyword-alphabet'], hint: 'A cipher wheel with a keyword-mixed alphabet: each letter moves along the wheel by the next digit of a repeating digit key.' });
  S('variant_beaufort', { id: 'coll_variant_beaufort', label: 'Variant Beaufort', types: ['beaufort'], hint: 'C = P - K (mod 26): Vigenère run backwards.' });
  S('progressive_caesar', { id: 'coll_progressive_caesar', label: 'Progressive Caesar (Trithemius)', types: ['progressive-key'], hint: 'The shift grows by a fixed step after every letter (Trithemius: 0, 1, 2, ...).' });
  S('fibonacci_shift', { id: 'coll_fibonacci_shift', label: 'Fibonacci Shift', types: ['progressive-key'], hint: 'The shift of the n-th letter is the n-th Fibonacci-like number (1, 2, 3, 5, 8, ... mod 26).' });
  S('word_length_caesar', { id: 'coll_word_length_caesar', label: 'Word-Length Caesar', types: ['progressive-key', 'caesar-shift'], hint: 'Each word is Caesar-shifted by the length of the word before it (the first by a key shift), optionally alternating direction.' });
  S('otp_letters', { id: 'coll_one_time_pad', label: 'One-Time Pad (letters)', types: ['one-time-pad'], hint: 'Vigenère with a random key as long as the message, never reused.' });
  S('delta', { id: 'coll_delta', label: 'Delta (Difference) Cipher', types: ['new:differential-cipher', 'autokey'], hint: 'Each letter after the first is the difference between it and the plaintext letter before it.' });
  S('neighbour_sum', { id: 'coll_neighbour_sum', label: 'Iterated Neighbour Sum', types: ['new:iterated-adjacent-sum'], hint: 'Several rounds of adding each letter\'s right-hand neighbour to it (mod 26); the last letter stays.' });
  S('two_square', { id: 'coll_two_square', label: 'Two-Square', types: ['two-square'], hint: 'Horizontal two-square: digraphs across two keyed 5x5 squares (I=J, X pads an odd length); a pair on one row comes out reversed.', rtNorm: (p) => pairUp(p) });
  S('four_square', { id: 'coll_four_square', label: 'Four-Square', types: ['four-square'], hint: 'Digraphs through two plain and two keyed 5x5 squares (I=J, X pads an odd length).', rtNorm: (p) => pairUp(p) });
  S('homophonic_playfair', { id: 'coll_homophonic_playfair', label: 'Homophonic Playfair (big square with homophone cells)', types: ['playfair', 'homophonic-substitution', 'new:homophonic-playfair'], hint: 'Playfair on a 6x6, 7x7 or 8x8 square that holds the 26 letters plus glyph cells that are extra homophones of common letters. Each plaintext letter picks one of its cells, then the usual rules apply (same row: right; same column: down; else swap columns), so one plaintext bigram has several ciphertext bigrams. A doubled letter with one cell becomes the cell below-right, twice; X pads an odd length. Modelled on r/codes 1oj9v8i (u/5th_street, "New type of encryption"), whose maker describes homophonic substitution combined with Playfair-style bigrams.', rtNorm: (p) => (p.length % 2 ? p + 'X' : p) });
  S('fractionated_morse', { id: 'coll_fractionated_morse', label: 'Fractionated Morse', types: ['fractionated-morse'], hint: 'Morse with x between letters, cut into trigrams of dot/dash/x, each trigram one letter of a keyword alphabet.' });
  S('route', { id: 'coll_route', label: 'Route Transposition', types: ['route-transposition'], hint: 'Written in rows of a grid, read off along a route: spiral, counter-spiral, snake (boustrophedon), columns, snaking columns, diagonals, or columns upward from the right.' });
  S('knight_diagonal', { id: 'coll_knight_diagonal', label: 'Diagonal (Knight-Move) Transposition', types: ['route-transposition'], hint: 'The Z340 transposition: the plaintext follows a "down 1, right 2" walk through 9x17 blocks (wrapping); the ciphertext is read in rows.' });
  S('turning_grille', { id: 'coll_turning_grille', label: 'Turning Grille', types: ['turning-grille'], hint: 'A square card with holes is turned clockwise three times; letters are written through the holes and the grid is read in rows.' });
  S('raster_grille', { id: 'coll_raster_grille', label: 'Raster Grille (Rasterschlüssel 44 style)', types: ['turning-grille', 'columnar-transposition'], hint: 'A grid with blocked cells: the text is written in rows into the open cells from a start cell, then read down the columns in key order (the scheme of the German Rasterschlüssel 44).' });
  S('amsco', { id: 'coll_amsco', label: 'AMSCO', types: ['amsco'], hint: 'Columnar transposition whose cells hold one and two letters alternately.' });
  S('cadenus', { id: 'coll_cadenus', label: 'Cadenus', types: ['cadenus'], hint: 'ACA Cadenus: 25 rows, one column per key letter; columns sorted by key letter and rotated up by its place in the 25-letter alphabet (W=V). Messages are padded with X to 25 x key length.', rtNorm: (p) => p + 'X'.repeat((25 - (p.length % 25)) % 25) });
  S('reverse', { id: 'coll_reverse', label: 'Reversed Text', types: ['reversal'], hint: 'The whole message written backwards.' });
  S('reverse_words', { id: 'coll_reverse_words', label: 'Reversed Words', types: ['reversal'], hint: 'Every word written backwards, words in their usual order.' });
  S('faro', { id: 'coll_faro', label: 'Faro Shuffle', types: ['block-swap'], hint: 'The text cut in half and the halves interleaved (a perfect riffle), one or more times.' });
  S('pair_swap', { id: 'coll_pair_swap', label: 'Adjacent Pair Swap', types: ['block-swap'], hint: 'Letters 1-2, 3-4, 5-6 ... trade places.' });
  S('josephus', { id: 'coll_josephus', label: 'Josephus Transposition', types: ['new:josephus-word-shuffle', 'skip-transposition'], hint: 'The letters stand in a circle and every k-th remaining one is taken out; the ciphertext is the order they leave in.' });
  S('word_columnar', { id: 'coll_word_columnar', label: 'Per-Word Columnar', types: ['columnar-transposition', 'anagram'], hint: 'Each word on its own is written under a keyword and read off by columns (a keyed anagram of every word).' });
  S('null_nth', { id: 'coll_null_every_nth', label: 'Null Cipher (every n-th letter)', types: ['text-steganography', 'skip-transposition'], hint: 'The message letters sit at a fixed place in blocks of n letters; the rest are English-frequency filler letters.' });
  S('dummy_groups', { id: 'coll_dummy_groups', label: 'Dummy (Null) Groups', types: ['new:dummy-groups', 'text-steganography'], hint: 'The letters sent in groups of five (or another size), with whole groups of filler letters slipped in at agreed group numbers; the receiver strikes those groups out before decrypting.' });
  S('word_null', { id: 'coll_word_null', label: 'Null Cipher (cover words)', types: ['text-steganography'], hint: 'Each message letter becomes a random cover word whose first (or 2nd, 3rd) letter is that letter: an acrostic of word initials.' });
  S('bacon_case', { id: 'coll_bacon_case', label: 'Bacon in Letter Case', types: ['bacon-cipher', 'text-steganography'], hint: 'Bacon\'s biliteral code hidden in the capitalisation of random cover words (capital = 1); 5 bits per letter or space, ended by code 27.' });

  // Z340 style: cyclic homophones, then the knight-move transposition on the
  // 2-digit symbols (not on digits).
  stage('z340', {
    name: 'Z340-Style', emits: 'text',
    fields: [F.keyword('Keyword (seeds the 00-99 code table)')].concat(knightFields),
    random: () => Object.assign({ keyword: randomWord(5, 9) }, knightRandom()),
    parse: (v) => Object.assign(knightParse(v), STAGES.homophonic_cyclic.parse(v)),
    info: (k) => `keyword=${k.keyword} ${k.rows}x${k.cols} blocks, down ${k.down} right ${k.right}`,
    enc: (s, k) => {
      const toks = STAGES.homophonic_cyclic.enc(s, k).match(/../g) || [];
      return permApply(toks, knightPerm(toks.length, k)).join('');
    },
    dec: (s, k) => {
      const toks = s.replace(/[^0-9]/g, '').match(/../g) || [];
      return STAGES.homophonic_cyclic.dec(permInvert(toks, knightPerm(toks.length, k)).join(''), k);
    },
    ctNorm: (s) => s.replace(/[^0-9]/g, ''),
    ratio: 2,
  });
  S('z340', { id: 'coll_z340_style', label: 'Z340-Style: Cyclic Homophonic + Knight-Move Transposition', types: ['homophonic-substitution', 'route-transposition'], hint: 'The Zodiac Z340 scheme: cyclic homophonic substitution (2-digit symbols), with the symbols laid along a "down 1, right 2" walk through 9x17 blocks and read in rows.' });

  // ======================================================================
  // COMPOSITES (multi-stage pipelines from the collection)
  // ======================================================================
  const C = composite;
  C({ id: 'coll_c_caesar_base64', label: 'Composite: Caesar -> Base64', types: ['caesar-shift', 'base64-family'], hint: 'Caesar on the letters, then Base64 of the result.' }, ['caesar_text', 'base64']);
  C({ id: 'coll_c_base64_caesar', label: 'Composite: Base64 -> Caesar', types: ['base64-family', 'caesar-shift'], hint: 'Base64, then a Caesar shift of the Base64 text\'s letters (case kept, digits and symbols untouched).' }, ['base64', 'caesar_text']);
  C({ id: 'coll_c_caesar_hex', label: 'Composite: Caesar -> ASCII Hex', types: ['caesar-shift', 'hex-ascii'], hint: 'Caesar on the letters, then the bytes in hex.' }, ['caesar_text', 'ascii_hex']);
  C({ id: 'coll_c_caesar_binary_morse', label: 'Composite: Caesar -> ASCII Binary -> Morse', types: ['caesar-shift', 'binary-ascii', 'morse-code'], hint: 'Caesar, then 8-bit binary, then the binary digits sent in Morse (0 = -----, 1 = .----).' }, ['caesar_text', 'ascii_bin', 'morse']);
  C({ id: 'coll_c_binary_morse', label: 'Composite: ASCII Binary -> Morse', types: ['binary-ascii', 'morse-code'], hint: '8-bit binary of the text, its 0s and 1s then sent in Morse.' }, ['ascii_bin', 'morse']);
  C({ id: 'coll_c_base64_scytale', label: 'Composite: Base64 -> Scytale', types: ['base64-family', 'scytale'], hint: 'Base64, then a scytale (rows around a rod) transposition of the Base64 characters.' }, ['base64', 'scytale_text']);
  C({ id: 'coll_c_nihilist_morse', label: 'Composite: Nihilist -> Morse', types: ['nihilist', 'polybius-square', 'morse-code'], hint: 'Nihilist sums, then the numbers sent in Morse.', rtNorm: jToI }, ['nihilist', 'morse']);
  C({ id: 'coll_c_caesar_a1z26_rot18_base64', label: 'Composite: Caesar -> A1Z26 -> ROT18 -> Base64', types: ['caesar-shift', 'a1z26', 'base64-family'], hint: 'Caesar, letter numbers, ROT18 (ROT13 on letters, ROT5 on digits), then Base64.', start: 'words', rtNorm: onlyLetters }, ['caesar_text', 'a1z26', 'rot18', 'base64']);
  C({ id: 'coll_c_base64_railfence', label: 'Composite: Base64 -> Rail Fence', types: ['base64-family', 'rail-fence'], hint: 'Base64, then a rail fence of the Base64 characters.' }, ['base64', 'rail_text']);
  C({ id: 'coll_c_reverse_rot47_hex', label: 'Composite: Reversed -> ROT47 -> ASCII Hex', types: ['reversal', 'rot47', 'hex-ascii'], hint: 'Text reversed, ROT47, then hex bytes.' }, ['reverse', 'rot47', 'ascii_hex']);
  C({ id: 'coll_c_base64_reverse_hex', label: 'Composite: Base64 -> Reversed -> ASCII Hex', types: ['base64-family', 'reversal', 'hex-ascii'], hint: 'Base64, reversed, then hex bytes.' }, ['base64', 'reverse', 'ascii_hex']);
  C({ id: 'coll_c_caesar_vigenere', label: 'Composite: Caesar -> Vigenère', types: ['caesar-shift', 'vigenere'], hint: 'A Caesar shift, then Vigenère.' }, ['caesar', fromCipher('vigenere', 'Vigenère')]);
  C({ id: 'coll_c_vigenere_hex', label: 'Composite: Vigenère -> ASCII Hex', types: ['vigenere', 'hex-ascii'], hint: 'Vigenère, then the letters as hex bytes.' }, [fromCipher('vigenere', 'Vigenère'), 'ascii_hex']);
  C({ id: 'coll_c_checkerboard_otp', label: 'Composite: Straddling Checkerboard -> Digit One-Time Pad', types: ['straddling-checkerboard', 'one-time-pad'], hint: 'Spy-style: letters to digits with a straddling checkerboard, then a one-time pad of digits added without carry, in 5-figure groups.' }, ['checkerboard', 'otp_digits']);
  C({ id: 'coll_c_three_historic_levels', label: 'Composite: Quagmire II -> Reversed Words -> Per-Word Columnar -> Bacon in Letter Case', types: ['quagmire', 'reversal', 'columnar-transposition', 'bacon-cipher', 'text-steganography'], hint: 'Quagmire II on the letters (word breaks kept), every word reversed, every word transposed under a keyword, and the result hidden as Bacon code in the capitals of cover words.' }, [fromCipher('quagmire2', 'Quagmire II'), 'reverse_words', 'word_columnar', 'bacon_case']);
  C({ id: 'coll_c_sub_columnar_dummies', label: 'Composite: Keyword Substitution -> Columnar Transposition -> Dummy Groups', types: ['keyword-alphabet', 'simple-substitution', 'columnar-transposition', 'new:dummy-groups'], hint: 'The "mixture of substitution and transposition" of the film Sebastian (1968): a keyword-alphabet substitution, then a keyed columnar transposition, then the result sent in 5-letter groups with dummy groups inserted at agreed group numbers.', rtNorm: onlyLetters }, ['keyword_sub', fromCipher('columnar_transposition', 'Columnar Transposition'), 'dummy_groups']);
  C({ id: 'coll_c_reverse_words_columnar', label: 'Composite: Reversed Words -> Per-Word Columnar', types: ['reversal', 'columnar-transposition'], hint: 'Every word reversed, then every word transposed under a keyword.' }, ['reverse_words', 'word_columnar']);
  C({ id: 'coll_c_morse_route', label: 'Composite: Morse -> Route', types: ['morse-code', 'route-transposition'], hint: 'Morse code laid in a grid and read along a route (snake, spiral ...).' }, ['morse', 'route']);
  C({ id: 'coll_c_caesar_null', label: 'Composite: Caesar -> Null Cipher (every n-th letter)', types: ['caesar-shift', 'skip-transposition', 'text-steganography'], hint: 'Caesar, then each letter hidden among n-1 filler letters.' }, ['caesar', 'null_nth']);
  C({ id: 'coll_c_a1z26_reverse', label: 'Composite: A1Z26 -> Reversed', types: ['a1z26', 'reversal'], hint: 'Letter numbers (often of a keyed alphabet, digits run together), then the whole string reversed.', rtNorm: onlyLetters }, ['a1z26', 'reverse']);
  C({ id: 'coll_c_reverse_words_a1z26', label: 'Composite: Reversed Words -> A1Z26', types: ['reversal', 'a1z26', 'simple-substitution'], hint: 'Every word reversed, then numbers over a (usually shuffled) alphabet.' }, ['reverse_words', 'a1z26_wb']);

  // Spanish strip cipher (cifra de cinta móvil, 1930s-40s), on 26 letters: a
  // fixed table spreads the numbers 00-99 over the 26 columns of the ordered
  // alphabet (3-4 per column, at most one per decade); a keyword-mixed strip
  // (keyword alphabet written in rows of 7, read by columns) slides under the
  // alphabet, set "X in Y" (strip letter X under alphabet letter Y). A letter
  // is found on the strip and replaced by the column's numbers in turn.
  function stripTable(seed) {
    const rng = rngFor('STRIPTABLE', seed);
    const cols = Array.from({ length: 26 }, () => []);
    for (let d = 0; d < 10; d++) {
      const order = Array.from({ length: 26 }, (_, i) => i).sort((a, b) => (cols[a].length - cols[b].length) || (rng() - 0.5));
      const pick = order.slice(0, 10);
      const units = shuffled([0, 1, 2, 3, 4, 5, 6, 7, 8, 9], rng);
      pick.forEach((c, i) => cols[c].push(String(d * 10 + units[i]).padStart(2, '0')));
    }
    cols.forEach((c) => c.sort());
    return cols;
  }
  function stripAlphabet(keyword) {
    const mixed = keyedAlphabet26(keyword);
    let out = '';
    for (let c = 0; c < 7; c++) for (let r = c; r < 26; r += 7) out += mixed[r];
    return out;
  }
  stage('strip_cipher', {
    name: 'Spanish Strip Cipher', emits: 'text',
    fields: [
      F.text('table', 'Table ("Clave") seed word: lays out 00-99 under the alphabet', 'e.g. PILAR'),
      F.keyword('Strip keyword'),
      F.text('position', 'Strip position "X in Y": strip letter X under alphabet letter Y (two letters, e.g. BC)', 'BC'),
    ],
    random: () => ({ table: randomWord(4, 8), keyword: randomWord(5, 9), position: ALPHABET[randInt(0, 25)] + ALPHABET[randInt(0, 25)] }),
    parse: (v) => {
      const table = needWord(v.table, 'Table seed');
      const keyword = needWord(v.keyword, 'Strip keyword');
      const pos = onlyLetters(String(v.position || '').replace(/\bIN\b/gi, ' '));
      if (pos.length !== 2) throw new Error('Give the strip position as two letters: strip letter, then the alphabet letter it sits under.');
      const strip = stripAlphabet(keyword), cols = stripTable(table);
      const off = strip.indexOf(pos[0]) - letterNum(pos[1]);
      const colOf = (ch) => mod(strip.indexOf(ch) - off, 26);
      const dec = {};
      cols.forEach((c, j) => c.forEach((n) => { dec[n] = strip[mod(j + off, 26)]; }));
      return { table, keyword, position: pos, strip, cols, colOf, dec };
    },
    info: (k) => `table=${k.table} strip=${k.strip} position ${k.position[0]} in ${k.position[1]}`,
    enc: (s, k) => {
      const used = {};
      return s.split('').map((ch) => {
        const col = k.cols[k.colOf(ch)];
        const i = used[ch] = ((used[ch] == null ? -1 : used[ch]) + 1) % col.length;
        return col[i];
      }).join(' ');
    },
    dec: (s, k) => (s.replace(/[^0-9]/g, '').match(/../g) || []).map((n) => k.dec[n] || '?').join(''),
    ctNorm: (s) => squash(s.replace(/[^0-9]/g, ' ')),
    ratio: 3,
  });
  S('strip_cipher', { id: 'coll_spanish_strip', label: 'Spanish Strip Cipher (cinta móvil)', types: ['new:strip-cipher', 'homophonic-substitution'], hint: 'The Spanish Civil War sliding-strip homophonic: a fixed table puts 3-4 of the numbers 00-99 under each alphabet letter; a keyword-mixed strip slides under the alphabet ("B in C"), and each plaintext letter, found on the strip, takes the numbers of its column in turn. 26-letter version (no Ñ).' });

  // Autokey over the 95 printable ASCII characters inside a keyed S-box L:
  // L(c[i]) = L(p[i]) + L(p[i-1]) (mod 95), with L(p[-1]) = init.
  const PRINTABLE = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)).join('');
  stage('sbox_autokey', {
    name: 'Keyed S-box Autokey', accepts: 'text', emits: 'text',
    fields: [F.text('key', 'Passphrase (shuffles the 95-character S-box and sets the start value)', 'e.g. honeybee')],
    random: () => ({ key: randomWord(5, 10).toLowerCase() }),
    parse: (v) => {
      const key = String(v.key == null ? '' : v.key);
      if (!key) throw new Error('The passphrase must not be empty.');
      const rng = rngFor('SBOX95', key);
      const box = shuffled(PRINTABLE.split(''), rng).join('');
      return { key, box, init: Math.floor(rng() * 95) };
    },
    info: (k) => `passphrase=${k.key} S-box=${k.box} init=${k.init}`,
    enc: (s, k) => {
      let prev = k.init, out = '';
      for (const ch of s.replace(/[\r\n\t]/g, ' ')) {
        const x = k.box.indexOf(ch);
        if (x < 0) throw new Error(`Only printable ASCII can be enciphered (got "${ch}").`);
        out += k.box[(x + prev) % 95];
        prev = x;
      }
      return out;
    },
    dec: (s, k) => {
      let prev = k.init, out = '';
      for (const ch of s) {
        const y = k.box.indexOf(ch);
        if (y < 0) continue;
        prev = mod(y - prev, 95);
        out += k.box[prev];
      }
      return out;
    },
    ctNorm: rawText,
  });
  S('sbox_autokey', { id: 'coll_sbox_autokey', label: 'Keyed S-box Autokey (printable ASCII)', types: ['new:keyed-sbox', 'autokey'], hint: 'An autokey over the 95 printable ASCII characters hidden behind a secret S-box L (a shuffle of those characters): L(c[i]) = L(p[i]) + L(p[i-1]) mod 95. Spaces and punctuation are enciphered too.' });

  // Permuted additive: each byte plus a different number 1..n (n = message
  // length), in an order drawn from a seeded generator; output in hex.
  stage('permuted_additive', {
    name: 'Permuted Additive', accepts: 'text', emits: 'text',
    fields: [F.num('seed', 'Seed of the additive order (whole number)', 0, 2147483647, 1)],
    random: () => ({ seed: String(randInt(0, 99999)) }),
    parse: (v) => ({ seed: toInt(v.seed == null || v.seed === '' ? '1' : v.seed, 'Seed', 0, 2147483647) }),
    info: (k) => `seed=${k.seed}, additives 1..n in seeded order`,
    enc: (s, k) => {
      const b = utf8(s);
      const adds = shuffled(Array.from({ length: b.length }, (_, i) => i + 1), rngFor('PERMADD', k.seed));
      return b.map((x, i) => ((x + adds[i]) & 255).toString(16).toUpperCase().padStart(2, '0')).join('');
    },
    dec: (s, k) => {
      const b = (s.replace(/[^0-9A-Fa-f]/g, '').match(/../g) || []).map((h) => parseInt(h, 16));
      const adds = shuffled(Array.from({ length: b.length }, (_, i) => i + 1), rngFor('PERMADD', k.seed));
      return fromUtf8(b.map((x, i) => (x - adds[i]) & 255));
    },
    ctNorm: (s) => s.replace(/[^0-9A-Fa-f]/g, ''),
    ratio: 2.2,
  });
  S('permuted_additive', { id: 'coll_permuted_additive', label: 'Permuted Additive (bytes, hex)', types: ['new:permuted-additive'], hint: 'Each character code plus a different additive from 1 to n (n = message length, each used once) in an order fixed by a seeded random generator, written in hex. The order here comes from this page\'s own generator, not from any particular library.' });

  // Two-line pair cipher (US Army 1950 "pseudo-code" style): two rings,
  // consonants (21) and vowels (5). Each plaintext letter is written as a
  // source letter s (line 1) and an instruction letter k (line 2). Same ring:
  // p = (s + k) / 2 in the ring; different rings: p = s + (k's number, A=1)
  // in s's ring.
  const CONS = 'BCDFGHJKLMNPQRSTVWXYZ', VOWS = 'AEIOU';
  const ringOf = (ch) => (VOWS.includes(ch) ? VOWS : CONS);
  stage('two_line_pair', {
    name: 'Two-Line Pair Cipher', emits: 'text',
    info: () => 'rings BCDFGHJKLMNPQRSTVWXYZ / AEIOU; same ring: midpoint; else source + instruction number',
    enc: (s) => {
      const src = [], ins = [];
      for (const ch of s) {
        const R = ringOf(ch), n = R.length, p = R.indexOf(ch);
        const k = ALPHABET[randInt(0, 25)];
        let x;
        if (ringOf(k) === R) x = mod(2 * p - R.indexOf(k), n);
        else x = mod(p - (letterNum(k) + 1), n);
        src.push(R[x]); ins.push(k);
      }
      return src.join('') + '\n' + ins.join('');
    },
    dec: (s) => {
      const lines = String(s).toUpperCase().split(/\n/).map(onlyLetters).filter(Boolean);
      let a, b;
      if (lines.length >= 2) { a = lines[0]; b = lines[1]; } else { const t = lines[0] || ''; a = t.replace(/(.)./g, '$1'); b = t.replace(/.(.)?/g, '$1'); }
      let out = '';
      for (let i = 0; i < Math.min(a.length, b.length); i++) {
        const sc = a[i], k = b[i], R = ringOf(sc), n = R.length, x = R.indexOf(sc);
        if (ringOf(k) === R) out += R[mod((x + R.indexOf(k)) * (n === 21 ? 11 : 3), n)];
        else out += R[mod(x + letterNum(k) + 1, n)];
      }
      return out;
    },
    ctNorm: (s) => String(s).toUpperCase().replace(/[^A-Z\n]/g, '').replace(/\n+/g, '\n').trim(),
    ratio: 2,
  });
  S('two_line_pair', { id: 'coll_two_line_pair', label: 'Two-Line Pair Cipher (vowel/consonant rings)', types: ['new:two-line-pair-cipher', 'vowel-consonant-code'], hint: 'Each plaintext letter becomes a source letter (line 1) and a free instruction letter (line 2). Consonants and vowels form two rings (21 and 5). Same ring: the plaintext is the midpoint of the two; different rings: the source moves on its own ring by the instruction letter\'s number (A=1). Every letter has 26 spellings.' });

  // Binary run lengths: a string of 0s and 1s written as the lengths of its
  // runs (starting with a run of 0s), as numbers or as letters (A=1).
  stage('run_lengths', {
    name: 'Run Lengths', accepts: 'text', emits: 'text',
    fields: [F.text('format', 'Format: numbers (space separated) or letters (A=1, B=2 ...)', 'numbers')],
    random: () => ({ format: Math.random() < 0.6 ? 'numbers' : 'letters' }),
    parse: (v) => ({ format: oneOf(v.format || 'numbers', 'Format', ['numbers', 'letters']) }),
    info: (k) => `run lengths of 0s and 1s as ${k.format}`,
    enc: (s, k) => {
      const bits = s.replace(/[^01]/g, '');
      const runs = [];
      let cur = '0', n = 0;
      for (const b of bits) { if (b === cur) n++; else { runs.push(n); cur = b; n = 1; } }
      runs.push(n);
      if (k.format === 'numbers') return runs.join(' ');
      if (runs.some((r) => r < 1 || r > 26)) throw new Error('Letters need runs of 1-26 starting with a 0.');
      return runs.map((r) => ALPHABET[r - 1]).join('');
    },
    dec: (s, k) => {
      const runs = k.format === 'numbers' ? squash(s.replace(/[^0-9]/g, ' ')).split(' ').filter(Boolean).map(Number)
        : onlyLetters(s).split('').map((ch) => letterNum(ch) + 1);
      const bits = runs.map((r, i) => (i % 2 ? '1' : '0').repeat(r)).join('');
      return (bits.match(/.{1,8}/g) || []).join(' ');
    },
    ctNorm: trimText,
    ratio: 0.45,
  });

  composite({ id: 'coll_c_binary_run_lengths', label: 'Composite: ASCII Binary -> Run Lengths', types: ['binary-ascii', 'new:run-length-encoding'], hint: 'The text\'s bytes in 8-bit binary, then written as the lengths of its runs of 0s and 1s (numbers, or letters A=1).' }, ['ascii_bin', 'run_lengths']);

  // Alberti cipher disk (first method, on a 26-letter disk): the outer ring
  // is A-Z, the inner ring a keyword-mixed alphabet in small letters. A
  // capital in the ciphertext tells the reader to turn the disk so the index
  // letter of the inner ring sits under that capital; the encipherer turns it
  // to a new random capital every few letters.
  stage('alberti', {
    name: 'Alberti Disk', emits: 'text',
    fields: [
      F.keyword('Inner disk keyword (mixes the small-letter ring)'),
      F.text('index', 'Index letter on the inner disk', 'k'),
      F.num('every', 'Letters between turns (0 = irregular, 3-12)', 0, 50, 0),
    ],
    random: () => ({ keyword: randomWord(5, 10), index: ALPHABET[randInt(0, 25)].toLowerCase(), every: String(Math.random() < 0.5 ? 0 : randInt(4, 12)) }),
    parse: (v) => {
      const keyword = needWord(v.keyword, 'Inner disk keyword');
      const index = onlyLetters(v.index || 'K');
      if (index.length !== 1) throw new Error('The index letter must be one letter.');
      return { keyword, inner: keyedAlphabet26(keyword), index, every: toInt(v.every == null || v.every === '' ? '0' : v.every, 'Letters between turns', 0, 50) };
    },
    info: (k) => `inner=${k.inner.toLowerCase()} index=${k.index.toLowerCase()} turns=${k.every ? 'every ' + k.every : 'irregular'}`,
    enc: (s, k) => {
      const ix = k.inner.indexOf(k.index);
      let out = '', shift = 0, left = 0;
      for (const ch of s) {
        if (left === 0) {
          const cap = randInt(0, 25);
          shift = cap - ix;
          out += ALPHABET[cap];
          left = k.every || randInt(3, 12);
        }
        out += k.inner[mod(letterNum(ch) - shift, 26)].toLowerCase();
        left--;
      }
      return out;
    },
    dec: (s, k) => {
      const ix = k.inner.indexOf(k.index);
      let out = '', shift = 0;
      for (const ch of s) {
        if (ch >= 'A' && ch <= 'Z') shift = letterNum(ch) - ix;
        else if (ch >= 'a' && ch <= 'z') out += ALPHABET[mod(k.inner.indexOf(ch.toUpperCase()) + shift, 26)];
      }
      return out;
    },
    ctNorm: (s) => String(s).replace(/[^A-Za-z]/g, ''),
    ratio: 1.15,
  });
  S('alberti', { id: 'coll_alberti_disk', label: 'Alberti Disk', types: ['alberti-disk'], hint: 'Alberti\'s cipher disk on 26 letters: plaintext on the outer A-Z ring, ciphertext from a keyword-mixed inner ring (small letters). Each capital in the ciphertext is a new disk setting: turn the inner index letter under it. The disk turns every few letters (fixed or irregular).' });

  // ----------------------------------------------------------------------
  // r/Decoders 1yu0ac3 ("I dare u to fully decode this to text", 2026):
  // sentence -> octal code points -> binary -> hex -> Morse -> each Morse
  // character's code as a Roman numeral -> QWERTY one key left -> turned
  // upside down (misc-crypto-mysteries dare-to-decode-upside-down-roman-morse).
  // ----------------------------------------------------------------------
  const ROMAN_STEPS = [[1000, 'M'], [900, 'CM'], [500, 'D'], [400, 'CD'], [100, 'C'], [90, 'XC'], [50, 'L'], [40, 'XL'],
    [10, 'X'], [9, 'IX'], [5, 'V'], [4, 'IV'], [1, 'I']];
  const ROMAN_VAL = { I: 1, V: 5, X: 10, L: 50, C: 100, D: 500, M: 1000 };
  // Codes of 4000 and up just repeat M (no overline notation).
  function toRoman(n) {
    if (!(n >= 1)) throw new Error('Roman numerals have no zero: code ' + n + '.');
    let out = '';
    for (const [v, r] of ROMAN_STEPS) while (n >= v) { out += r; n -= v; }
    return out;
  }
  function fromRoman(r) {
    let t = 0;
    for (let i = 0; i < r.length; i++) {
      const v = ROMAN_VAL[r[i]];
      if (!v) return null;
      t += i + 1 < r.length && ROMAN_VAL[r[i + 1]] > v ? -v : v;
    }
    return t > 0 && toRoman(t) === r ? t : null;
  }
  stage('roman_codes', {
    name: 'Roman Numeral Character Codes', accepts: 'text', emits: 'text',
    info: () => 'character codes as Roman numerals, space-separated',
    enc: (s) => Array.from(s).map((ch) => toRoman(ch.codePointAt(0))).join(' '),
    dec: (s) => squash(s).split(' ').filter(Boolean).map((t) => {
      const n = fromRoman(t.toUpperCase());
      return n && n <= 0x10FFFF ? String.fromCodePoint(n) : '?';
    }).join(''),
    ctNorm: trimText,
    ratio: 6,
  });
  // Unicode code points (not UTF-8 bytes), unpadded: the dog-face emoji in
  // octal is 372066, where ASCII Octal would give four 3-digit bytes.
  stage('codepoints_base', {
    name: 'Code Points in Base N', accepts: 'text', emits: 'text',
    fields: [F.num('base', 'Base: 2, 8, 10 or 16', 2, 16, 8)],
    random: () => ({ base: String(randChoice([2, 8, 8, 10, 16])) }),
    parse: (v) => {
      const base = toInt(v.base == null || v.base === '' ? '8' : v.base, 'Base', 2, 16);
      if (![2, 8, 10, 16].includes(base)) throw new Error('Base must be 2, 8, 10 or 16.');
      return { base };
    },
    info: (k) => `code points in base ${k.base}, unpadded`,
    enc: (s, k) => Array.from(s).map((ch) => ch.codePointAt(0).toString(k.base).toUpperCase()).join(' '),
    dec: (s, k) => squash(s).split(' ').filter(Boolean).map((t) => {
      const ok = { 2: /^[01]+$/, 8: /^[0-7]+$/, 10: /^\d+$/, 16: /^[0-9A-Fa-f]+$/ }[k.base].test(t);
      const n = ok ? parseInt(t, k.base) : NaN;
      return n >= 0 && n <= 0x10FFFF ? String.fromCodePoint(n) : '?';
    }).join(''),
    ctNorm: trimText,
    ratio: 4,
  });
  // The whole text turned 180 degrees: reversed, capitals swapped for their
  // rotated look-alikes, spaces and other characters kept (Upside-Down
  // Letters above drops them). Flip-text tools differ on K: ⋊ or the Lisu
  // letter ꓘ (U+A4D8); decoding accepts both.
  const TURNED_K = ['⋊', 'ꓘ'];
  stage('upside_down_text', {
    name: 'Upside-Down Text', accepts: 'text', emits: 'text',
    fields: [F.text('k', 'Glyph for a turned K: ⋊ or ꓘ', '⋊')],
    random: () => ({ k: randChoice(TURNED_K) }),
    parse: (v) => {
      const k = String(v.k == null || v.k === '' ? '⋊' : v.k).trim();
      if (!TURNED_K.includes(k)) throw new Error('The turned K must be ⋊ or ꓘ.');
      return { k };
    },
    info: (k) => `rotated 180 degrees, K=${k.k}`,
    enc: (s, k) => Array.from(s).reverse().map((ch) => (ch === 'K' ? k.k : ROT180.enc[ch] || ch)).join(''),
    dec: (s) => Array.from(s).reverse().map((ch) => (TURNED_K.includes(ch) ? 'K' : ROT180.dec[ch] || ch)).join(''),
    ctNorm: trimText,
  });
  S('roman_codes', { id: 'coll_roman_codes', label: 'Roman Numeral Character Codes', types: ['new:roman-numeral-codes', 'decimal-ascii'], hint: 'Every character (spaces too) as its character code written in Roman numerals, separated by spaces: A = 65 = LXV, space = 32 = XXXII.' });
  S('codepoints_base', { id: 'coll_codepoints_base', label: 'Code Points in Base N', types: ['unicode-encoding', 'base-conversion'], hint: 'Every character\'s Unicode code point, unpadded, in base 2, 8, 10 or 16, separated by spaces (not UTF-8 bytes: an emoji stays one number).' });
  C({ id: 'coll_c_morse_roman_keyboard_upside', label: 'Composite: Morse -> Roman Numeral Codes -> Keyboard Shift -> Upside-Down Text', types: ['morse-code', 'new:roman-numeral-codes', 'keyboard-cipher', 'lookalike-glyphs', 'reversal'], hint: 'Morse, then each Morse character\'s code as a Roman numeral (- = XLV, . = XLVI, space = XXXII, / = XLVII), the numeral letters moved along the QWERTY row, and the whole string turned upside down: the outer layers of r/Decoders 1yu0ac3 (ƆꓘZ = dash).' }, ['morse', 'roman_codes', 'keyboard_shift', 'upside_down_text']);

  // A1Z26 length-key grid: rows of digits, all the same width. A message row
  // holds A1Z26 numbers run together (unsplittable on its own), a key row of
  // 1s and 2s padded with 0s gives each number's digit length, and every
  // other row is a decoy: random digits, or pi / e with 1-3 digits changed.
  // r/codes 8y1ffl "Found a 13x14 Number Grid" (u/FoldingPapers, 2018): key
  // 1 2 2 1 2 1 2 2 0 0 X 0 0 in row 3, message 3151471812019 =
  // 3 15 14 7 18 1 20 19 = CONGRATS in row 9, pi in row 4, e in row 10.
  // Longer messages use one block (decoys, key row, decoys, message row,
  // decoys) per message row; a message row's unused tail is random digits.
  const LK_PI = '31415926535897932384626433832795028841971693993751058209749445923078164062862089986280348253421170679';
  const LK_E = '71828182845904523536028747135266249775724709369995957496696762772407663035354759457138217852516642742';
  stage('lenkey_grid', {
    name: 'A1Z26 Length-Key Grid', emits: 'text',
    fields: [
      F.num('width', 'Row width in digits', 4, 40, 13),
      F.num('before', 'Decoy rows before each key row', 0, 20, 2),
      F.num('between', 'Decoy rows between a key row and its message row', 0, 20, 5),
      F.num('after', 'Decoy rows after each message row', 0, 20, 5),
      F.text('decoys', 'Decoy rows: constants (pi and e with 1-3 digits changed, mixed with random rows) or random', 'constants'),
    ],
    random: () => ({
      width: String(randInt(10, 16)), before: String(randInt(0, 3)), between: String(randInt(1, 6)),
      after: String(randInt(0, 5)), decoys: randChoice(['constants', 'random']),
    }),
    parse: (v) => {
      const n = (x, d, name, lo, hi) => toInt(x == null || x === '' ? d : x, name, lo, hi);
      return {
        width: n(v.width, '13', 'Row width', 4, 40),
        before: n(v.before, '2', 'Decoy rows before', 0, 20),
        between: n(v.between, '5', 'Decoy rows between', 0, 20),
        after: n(v.after, '5', 'Decoy rows after', 0, 20),
        decoys: oneOf(v.decoys || 'constants', 'Decoy rows', ['constants', 'random']),
      };
    },
    info: (k) => `rows of ${k.width} digits; each block = ${k.before} decoy, key row (digit lengths, 0-padded), ${k.between} decoy, message row (A1Z26 run), ${k.after} decoy; decoys ${k.decoys}`,
    enc: (s, k) => {
      const W = k.width;
      const nums = Array.from(s).map((ch) => String(letterNum(ch) + 1));
      if (!nums.length) return '';
      const rand = (n) => { let t = ''; for (let i = 0; i < n; i++) t += randInt(0, 9); return t; };
      const off = { pi: 0, e: 0 };
      const decoy = () => {
        if (k.decoys !== 'constants' || Math.random() < 0.6) return rand(W);
        const which = Math.random() < 0.5 ? 'pi' : 'e';
        const src = which === 'pi' ? LK_PI : LK_E;
        if (off[which] + W > src.length) off[which] = 0;
        const row = src.slice(off[which], off[which] + W).split('');
        off[which] += W;
        const changes = randInt(1, 3);
        for (let c = 0; c < changes; c++) {
          const j = randInt(0, W - 1);
          row[j] = String((+row[j] + randInt(1, 9)) % 10);
        }
        return row.join('');
      };
      const lines = [];
      let cur = [];
      for (const x of nums) {
        if (cur.join('').length + x.length > W) { lines.push(cur); cur = []; }
        cur.push(x);
      }
      if (cur.length) lines.push(cur);
      const rows = [];
      for (const line of lines) {
        const msg = line.join('');
        for (let i = 0; i < k.before; i++) rows.push(decoy());
        rows.push(line.map((x) => x.length).join('').padEnd(W, '0'));
        for (let i = 0; i < k.between; i++) rows.push(decoy());
        rows.push(msg + rand(W - msg.length));
        for (let i = 0; i < k.after; i++) rows.push(decoy());
      }
      return rows.join('\n');
    },
    dec: (s, k) => {
      const rows = String(s).replace(/\r\n?/g, '\n').split('\n')
        .map((l) => l.replace(/[^0-9Xx?]/g, '')).filter(Boolean);
      const B = k.before + k.between + k.after + 2;
      let out = '';
      for (let b = 0; b * B + k.before + 1 + k.between < rows.length; b++) {
        const keyRow = rows[b * B + k.before];
        const msgRow = rows[b * B + k.before + 1 + k.between];
        let p = 0;
        for (const ch of keyRow) {
          const z = /[0-9]/.test(ch) ? +ch : 0;   // a scribbled-out key digit (X) counts as 0
          if (!z) continue;
          const chunk = msgRow.slice(p, p + z);
          p += z;
          const v = /^[1-9][0-9]?$/.test(chunk) ? parseInt(chunk, 10) : 0;
          out += v >= 1 && v <= 26 ? ALPHABET[v - 1] : '?';
        }
      }
      return out;
    },
    ctNorm: (s) => String(s).replace(/\r\n?/g, '\n').split('\n')
      .map((l) => l.replace(/[^0-9Xx?]/g, '').toUpperCase()).filter(Boolean).join('\n'),
    ratio: 16,
  });
  S('lenkey_grid', { id: 'coll_a1z26_length_key_grid', label: 'A1Z26 Length-Key Grid (decoy rows)', types: ['a1z26', 'new:length-key-grid', 'text-steganography'], hint: 'Rows of digits of one width. A message row holds A1Z26 numbers run together, which cannot be split on their own; a key row of 1s and 2s (padded with 0s) gives each number\'s digit length (1 2 2 1 2 1 2 2 cuts 3151471812019 into 3 15 14 7 18 1 20 19 = CONGRATS). All other rows are decoys: random digits, or pi and e with a few digits changed. From r/codes 8y1ffl.' });

  L.collection = {
    STAGES, stage, standalone, composite, fromCipher, ADDED, helpers: {
      wordsOf, rawText, trimText, squash, utf8, fromUtf8, b64enc, b64dec, rngFor, toInt, oneOf, needWord, digitsOf,
      permApply, permInvert, routeOrder, knightWalk, grilleOrder, MORSE, B64_STD, F, randomWord,
    },
  };
})(typeof window !== 'undefined' ? window : globalThis);
