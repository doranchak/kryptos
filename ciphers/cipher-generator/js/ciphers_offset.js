// ============================================================================
// Position-offset polyalphabetic ciphers: a periodic polyalphabetic cipher
// (Vigenere, Beaufort, Porta, Autokey, Quagmire I-IV) in which every letter is
// also shifted by an amount computed from its position alone,
//
//     O(n) = sum over terms t of  c_t * (n mod m_t),      n = i + origin   (i = 0, 1, 2, ...)
//
// written as an offset string: "+5-12" is O(n) = (n mod 5) - (n mod 12); a
// coefficient other than 1 is written "+2*7" (2 * (n mod 7)). With origin 1 the
// first letter has n = 1. The form also accepts "i mod 5 - i mod 12".
//
// Where the offset goes (the "placement"), all on the straight A-Z alphabet
// unless it is the key shift:
//   ct   added to the ciphertext letter after the base cipher
//   pt   added to the plaintext letter before the base cipher
//   key  added to the key shift inside the tableau (how far the cipher
//        alphabet slides), or for Porta to the key letter
//
// Quagmire I-IV follow ciphers.js (the ACA convention): a tableau with a
// plaintext alphabet A_P and a ciphertext alphabet A_C,
//     C = A_C[ A_P^-1[P] + s ],   s = the indicator letter's shift
// Quagmire I: A_P keyed, A_C straight. II: A_P straight, A_C keyed. III: both the
// same keyed alphabet. IV: two keyed alphabets.
//
// Where the alphabet a placement acts on is straight, two placements give the
// same cipher (Vigenere: all three; Quagmire I: ct = key; Quagmire II: pt = key;
// Beaufort, Autokey: the offset only moves the key), so each distinct cipher is
// registered once: 14 types, ids poff_<base>[_pt | _key].
//
// Example (an exact vector in scripts/test_ciphers_offset.js): Quagmire II with
// keyword GIRASOL, indicator XGOWH, offset +5-12, origin 1 (offset on the
// ciphertext letter). Read in the decrypt direction, the same cipher is a
// Quagmire I tableau applied to the ciphertext once the offset is removed:
// PT = Q1(CT - O).
//
// randomKey(opts): the base cipher's own random key (dictionary words), and an
// offset of 1-3 terms (moduli 2-20, distinct, signs +/-1, at least one modulus
// that does not divide the key period, since such a term would only change the
// keyword), origin 0 or 1. With opts.theme the keywords, indicators and
// alphabets come from the Kryptos sculpture (as in ciphers_k4like.js).
// ============================================================================
(function (global) {
  'use strict';

  const L = global.CipherLib;
  const { CIPHERS, ALPHABET, mod, letterNum, numLetter, onlyLetters, randInt, randChoice, keyedAlphabet26,
    pickDictionaryWord, pickDistinctDictionaryWords } = L;

  const MAX_RANDOM_MODULUS = 20;
  const FALLBACK_THEME = ['KRYPTOS', 'PALIMPSEST', 'ABSCISSA', 'BERLINCLOCK', 'EASTNORTHEAST'];
  const themeWords = () => (L.k4like && L.k4like.THEME_WORDS) || FALLBACK_THEME;
  const THEME_ALPHABET_WORDS = ['KRYPTOS', 'KRYPTOS', 'KRYPTOS', 'PALIMPSEST', 'ABSCISSA', 'BERLINCLOCK', 'EASTNORTHEAST'];

  // ---------------------------------------------------------------------
  // The offset
  // ---------------------------------------------------------------------
  // spec = { terms: [{ coef, modulus }], origin }
  function offsetText(spec) {
    return spec.terms.map((t) => {
      const sign = t.coef < 0 ? '-' : '+';
      const a = Math.abs(t.coef);
      return sign + (a === 1 ? '' : a + '*') + t.modulus;
    }).join('');
  }

  function parseOffset(raw) {
    // forgiving: "+5-12", "5,-12", "i mod 5 - i mod 12", "+(n%5)-(n%12)", "+2*7"
    let s = String(raw == null ? '' : raw).toLowerCase();
    s = s.replace(/mod|%|[()\s,;in]/g, (m) => (m === ',' || m === ';' ? '+' : ''));
    s = s.replace(/\+\+/g, '+').replace(/\+-/g, '-').replace(/^\+/, '');
    if (!s) throw new Error('Offset must have at least one term, e.g. +5-12 for (n mod 5) - (n mod 12).');
    if (!/^[+-]?\d+(\*\d+)?([+-]\d+(\*\d+)?)*$/.test(s)) {
      throw new Error('Offset must look like +5-12 ((n mod 5) - (n mod 12)) or +2*7 (2 * (n mod 7)).');
    }
    const terms = [];
    const re = /([+-]?)(\d+)(?:\*(\d+))?/g;
    let m;
    while ((m = re.exec(s)) !== null) {
      const sign = m[1] === '-' ? -1 : 1;
      const coef = sign * (m[3] !== undefined ? parseInt(m[2], 10) : 1);
      const modulus = parseInt(m[3] !== undefined ? m[3] : m[2], 10);
      if (modulus < 2) throw new Error('Every offset modulus must be at least 2 (n mod 1 is always 0).');
      if (mod(coef, 26) === 0) throw new Error('An offset coefficient that is a multiple of 26 does nothing.');
      terms.push({ coef, modulus });
    }
    return terms;
  }

  function parseOrigin(raw) {
    const s = String(raw == null ? '' : raw).trim();
    if (s === '') return 1;
    if (!/^-?\d+$/.test(s)) throw new Error('Origin (position of the first letter) must be an integer, usually 1 or 0.');
    return parseInt(s, 10);
  }

  // O[i] for i = 0..n-1, reduced mod 26
  function offsets(n, spec) {
    const out = new Array(n);
    for (let i = 0; i < n; i++) {
      let v = 0;
      for (const t of spec.terms) v += t.coef * mod(i + spec.origin, t.modulus);
      out[i] = mod(v, 26);
    }
    return out;
  }

  function randomOffset(period) {
    const r = Math.random();
    const nTerms = r < 0.25 ? 1 : r < 0.8 ? 2 : 3;
    for (let tries = 0; tries < 200; tries++) {
      const moduli = [];
      while (moduli.length < nTerms) {
        const m = randInt(2, MAX_RANDOM_MODULUS);
        if (moduli.indexOf(m) < 0) moduli.push(m);
      }
      // a modulus that divides the key period is absorbed by the keyword on a straight alphabet:
      // keep at least one that does not, so the offset is never just a different keyword
      if (period && moduli.every((m) => period % m === 0)) continue;
      return { terms: moduli.map((m) => ({ coef: Math.random() < 0.5 ? 1 : -1, modulus: m })), origin: Math.random() < 0.5 ? 1 : 0 };
    }
    return { terms: [{ coef: 1, modulus: period + 1 }], origin: 1 };
  }

  // ---------------------------------------------------------------------
  // Base ciphers, as numeric tableaux
  // ---------------------------------------------------------------------
  const invOf = (alph) => { const m = new Array(26); for (let i = 0; i < 26; i++) m[letterNum(alph[i])] = i; return m; };
  const IDENT = ALPHABET.split('').map((_, i) => i);

  // Quagmire I-IV: { AP, APinv, AC, ACinv, shifts }, C = AC[APinv[P] + s_j] on alphabet indices
  function quagTableau(kind, key) {
    const ind = key.indicator;
    if (kind === 1) {
      const M = keyedAlphabet26(key.keyword), Minv = invOf(M), anchor = Minv[0];
      return { AP: M, APinv: Minv, AC: ALPHABET, ACinv: IDENT, shifts: ind.split('').map((k) => mod(letterNum(k) - anchor, 26)) };
    }
    if (kind === 2) {
      const M = keyedAlphabet26(key.keyword), Minv = invOf(M);
      return { AP: ALPHABET, APinv: IDENT, AC: M, ACinv: Minv, shifts: ind.split('').map((k) => Minv[letterNum(k)]) };
    }
    if (kind === 3) {
      const M = keyedAlphabet26(key.keyword), Minv = invOf(M);
      return { AP: M, APinv: Minv, AC: M, ACinv: Minv, shifts: ind.split('').map((k) => Minv[letterNum(k)]) };
    }
    const M1 = keyedAlphabet26(key.keyword1), M2 = keyedAlphabet26(key.keyword2), M2inv = invOf(M2);
    return { AP: M1, APinv: invOf(M1), AC: M2, ACinv: M2inv, shifts: ind.split('').map((k) => M2inv[letterNum(k)]) };
  }

  function quagEncrypt(kind, placement, pt, key) {
    const T = quagTableau(kind, key), O = offsets(pt.length, key.offset), Ls = T.shifts.length;
    let out = '';
    for (let i = 0; i < pt.length; i++) {
      const s = T.shifts[i % Ls];
      let p = letterNum(pt[i]);
      if (placement === 'pt') p = mod(p + O[i], 26);
      let idx = T.APinv[p] + s;
      if (placement === 'key') idx += O[i];
      let c = letterNum(T.AC[mod(idx, 26)]);
      if (placement === 'ct') c += O[i];
      out += numLetter(c);
    }
    return out;
  }

  function quagDecrypt(kind, placement, ct, key) {
    const T = quagTableau(kind, key), O = offsets(ct.length, key.offset), Ls = T.shifts.length;
    let out = '';
    for (let i = 0; i < ct.length; i++) {
      const s = T.shifts[i % Ls];
      let c = letterNum(ct[i]);
      if (placement === 'ct') c = mod(c - O[i], 26);
      let idx = T.ACinv[c] - s;
      if (placement === 'key') idx -= O[i];
      let p = letterNum(T.AP[mod(idx, 26)]);
      if (placement === 'pt') p -= O[i];
      out += numLetter(p);
    }
    return out;
  }

  function portaLetter(p, g) {
    if (p < 13) return 13 + mod(p + g, 13);
    return mod((p - 13) - g, 13);
  }

  const BASES = {
    vigenere: {
      label: 'Vigenere', keyKind: 'keyword',
      period: (key) => key.keyword.length,
      encrypt(pt, key) {
        const k = key.keyword, O = offsets(pt.length, key.offset);
        return pt.split('').map((ch, i) => numLetter(letterNum(ch) + letterNum(k[i % k.length]) + O[i])).join('');
      },
      decrypt(ct, key) {
        const k = key.keyword, O = offsets(ct.length, key.offset);
        return ct.split('').map((ch, i) => numLetter(letterNum(ch) - letterNum(k[i % k.length]) - O[i])).join('');
      },
    },
    beaufort: {
      label: 'Beaufort', keyKind: 'keyword',
      period: (key) => key.keyword.length,
      // C = K - P + O, so P = K + O - C
      encrypt(pt, key) {
        const k = key.keyword, O = offsets(pt.length, key.offset);
        return pt.split('').map((ch, i) => numLetter(letterNum(k[i % k.length]) - letterNum(ch) + O[i])).join('');
      },
      decrypt(ct, key) {
        const k = key.keyword, O = offsets(ct.length, key.offset);
        return ct.split('').map((ch, i) => numLetter(letterNum(k[i % k.length]) + O[i] - letterNum(ch))).join('');
      },
    },
    porta: {
      label: 'Porta', keyKind: 'keyword', placementText: 'key letter',
      period: (key) => key.keyword.length,
      // the key letter moves by O(n): the Porta alphabet is the one of key letter k + O(n)
      encrypt(pt, key) {
        const k = key.keyword, O = offsets(pt.length, key.offset);
        return pt.split('').map((ch, i) => numLetter(portaLetter(letterNum(ch), Math.floor(mod(letterNum(k[i % k.length]) + O[i], 26) / 2)))).join('');
      },
      decrypt(ct, key) { return BASES.porta.encrypt(ct, key); },  // still self-reciprocal letter by letter
    },
    autokey: {
      label: 'Autokey', keyKind: 'primer',
      period: () => 0,
      // C = P + K + O, K = the primer, then the plaintext itself
      encrypt(pt, key) {
        const stream = (key.primer + pt).slice(0, pt.length), O = offsets(pt.length, key.offset);
        return pt.split('').map((ch, i) => numLetter(letterNum(ch) + letterNum(stream[i]) + O[i])).join('');
      },
      decrypt(ct, key) {
        const O = offsets(ct.length, key.offset), primer = key.primer;
        let pt = '';
        for (let i = 0; i < ct.length; i++) {
          const kch = i < primer.length ? primer[i] : pt[i - primer.length];
          pt += numLetter(letterNum(ct[i]) - letterNum(kch) - O[i]);
        }
        return pt;
      },
    },
  };
  [1, 2, 3, 4].forEach((kind) => {
    BASES['quagmire' + kind] = {
      label: 'Quagmire ' + ['I', 'II', 'III', 'IV'][kind - 1], keyKind: kind === 4 ? 'quag4' : 'quag', kind,
      period: (key) => key.indicator.length,
    };
  });

  // ---------------------------------------------------------------------
  // Key fields / random keys / key info per key kind
  // ---------------------------------------------------------------------
  const OFFSET_FIELDS = [
    { name: 'offset', label: 'Position offset: +m / -m terms, O(n) = sum of +/-(n mod m)', type: 'text', placeholder: 'e.g. +5-12' },
    { name: 'origin', label: 'Origin: n of the first letter', type: 'number', placeholder: '1' },
  ];

  function baseFields(kk) {
    if (kk === 'keyword') return [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. LEMON' }];
    if (kk === 'primer') return [{ name: 'primer', label: 'Primer keyword', type: 'text', placeholder: 'e.g. QUEEN' }];
    if (kk === 'quag') {
      return [{ name: 'keyword', label: 'Keyword (keyed alphabet)', type: 'text', placeholder: 'e.g. KRYPTOS' },
        { name: 'indicator', label: 'Indicator (cycle) word', type: 'text', placeholder: 'e.g. PALIMPSEST' }];
    }
    return [{ name: 'keyword1', label: 'Keyword 1 (plaintext alphabet)', type: 'text', placeholder: 'e.g. KRYPTOS' },
      { name: 'keyword2', label: 'Keyword 2 (ciphertext alphabet)', type: 'text', placeholder: 'e.g. ABSCISSA' },
      { name: 'indicator', label: 'Indicator (cycle) word', type: 'text', placeholder: 'e.g. PALIMPSEST' }];
  }

  function randomBaseKey(kk, theme) {
    if (theme) {
      const tw = themeWords();
      const word = () => randChoice(tw);
      if (kk === 'keyword') return { keyword: word() };
      if (kk === 'primer') return { primer: word() };
      if (kk === 'quag') return { keyword: randChoice(THEME_ALPHABET_WORDS), indicator: word() };
      let k2 = randChoice(THEME_ALPHABET_WORDS);
      const k1 = randChoice(THEME_ALPHABET_WORDS);
      for (let t = 0; t < 20 && k2 === k1; t++) k2 = randChoice(THEME_ALPHABET_WORDS);
      return { keyword1: k1, keyword2: k2, indicator: word() };
    }
    if (kk === 'keyword') return { keyword: pickDictionaryWord(4, 10) };
    if (kk === 'primer') return { primer: pickDictionaryWord(4, 10) };
    if (kk === 'quag') { const [keyword, indicator] = pickDistinctDictionaryWords(2, 5, 9); return { keyword, indicator }; }
    const [keyword1, keyword2, indicator] = pickDistinctDictionaryWords(3, 5, 9);
    return { keyword1, keyword2, indicator };
  }

  function baseKeyFromValues(kk, values) {
    const word = (name, label) => { const w = onlyLetters(values[name]); if (!w) throw new Error(`${label} must not be empty.`); return w; };
    if (kk === 'keyword') return { keyword: word('keyword', 'Keyword') };
    if (kk === 'primer') return { primer: word('primer', 'Primer keyword') };
    if (kk === 'quag') return { keyword: word('keyword', 'Keyword'), indicator: word('indicator', 'Indicator word') };
    return { keyword1: word('keyword1', 'Keyword 1'), keyword2: word('keyword2', 'Keyword 2'), indicator: word('indicator', 'Indicator word') };
  }

  function baseKeyInfo(kk, key) {
    if (kk === 'keyword') return `keyword=${key.keyword}`;
    if (kk === 'primer') return `primer=${key.primer}`;
    if (kk === 'quag') return `keyword=${key.keyword} indicator=${key.indicator}`;
    return `keyword1=${key.keyword1} keyword2=${key.keyword2} indicator=${key.indicator}`;
  }

  // ---------------------------------------------------------------------
  // Registration
  // ---------------------------------------------------------------------
  const PLACEMENT_TEXT = { ct: 'ciphertext letter', pt: 'plaintext letter', key: 'key shift' };
  const TYPES = [
    ['vigenere', 'ct'], ['beaufort', 'ct'], ['porta', 'key'], ['autokey', 'ct'],
    ['quagmire1', 'ct'], ['quagmire1', 'pt'],
    ['quagmire2', 'ct'], ['quagmire2', 'key'],
    ['quagmire3', 'ct'], ['quagmire3', 'pt'], ['quagmire3', 'key'],
    ['quagmire4', 'ct'], ['quagmire4', 'pt'], ['quagmire4', 'key'],
  ];
  const HINTS = {
    ct: 'the offset is added to each ciphertext letter (straight A-Z) after the tableau',
    pt: 'the offset is added to each plaintext letter (straight A-Z) before the tableau',
    key: 'the offset is added to the key shift: the cipher alphabet slides by the indicator shift plus O(n)',
  };

  const SCHEMES = [];
  TYPES.forEach(([baseId, placement]) => {
    const base = BASES[baseId];
    const quag = !!base.kind;
    // the default placement of each base keeps the plain id (poff_quagmire2 = offset on the ciphertext letter)
    const id = 'poff_' + baseId + (placement === 'ct' || baseId === 'porta' ? '' : '_' + placement);
    const where = base.placementText || PLACEMENT_TEXT[placement];
    const label = quag ? `Position Offset: ${base.label} (on ${where})` : `Position Offset: ${base.label}`
      + (baseId === 'porta' ? ' (on key letter)' : '');
    const kk = base.keyKind;
    const def = {
      id, label, family: 'position offset', base: baseId, placement,
      fields: baseFields(kk).concat(OFFSET_FIELDS),
      hint: `${base.label} with a position offset O(n) = sum of +/-(n mod m) terms: `
        + (baseId === 'porta' ? 'the key letter moves by O(n) before its Porta alphabet is chosen.'
          : baseId === 'vigenere' || baseId === 'beaufort' || baseId === 'autokey'
            ? 'the offset is added to each ciphertext letter (on this straight-alphabet cipher it is the same as adding it to the key).'
            : HINTS[placement] + '.'),
      randomKey(opts) {
        const o = opts || {};
        const bk = randomBaseKey(kk, !!o.theme);
        const offset = randomOffset(base.period(bk));
        const key = Object.assign({}, bk, { offset });
        const values = Object.assign({}, bk, { offset: offsetText(offset), origin: String(offset.origin) });
        return { key, values };
      },
      keyFromValues(values) {
        const key = baseKeyFromValues(kk, values);
        key.offset = { terms: parseOffset(values.offset), origin: parseOrigin(values.origin) };
        return key;
      },
      keyInfo(key) { return `${baseKeyInfo(kk, key)} offset=${offsetText(key.offset)} origin=${key.offset.origin}`; },
      encrypt(pt, key) { return quag ? quagEncrypt(base.kind, placement, pt, key) : base.encrypt(pt, key); },
      decrypt(ct, key) { return quag ? quagDecrypt(base.kind, placement, ct, key) : base.decrypt(ct, key); },
    };
    if (CIPHERS[id]) throw new Error(`duplicate cipher id ${id}`);
    CIPHERS[id] = def;
    SCHEMES.push(def);
  });

  L.positionOffset = { SCHEMES, offsets, offsetText, parseOffset, parseOrigin, randomOffset, quagTableau };
})(typeof window !== 'undefined' ? window : globalThis);
