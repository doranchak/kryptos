// ============================================================================
// K4-like cipher family: layered ("palimpsest") schemes built to explore how
// the statistical oddities of the Kryptos K4 ciphertext could arise -- the
// excess of doubled letters, their alignment in rows of 7, the repeats at
// lag 7 and the repeated vertical bigrams at width 21 -- while keeping the
// flat letter counts of a masked text.
//
// Every scheme is a pipeline of one to three LAYERS, each an invertible
// letters-to-letters step of the same length:
//   periodic   repeating-key tableau (Vigenere / Beaufort / Variant; optional keyed alphabet = Quagmire III)
//   running    the same with a long key text (a "mask"): corpus text, or sculpture text via @presets
//   autokey    key = the letter one grid row up (ciphertext or plaintext feedback), optionally
//              "one column keyed by its left neighbour" (2-D feedback on a grid)
//   tableau    progressive key read off a keyed tableau laid under the message grid
//   clock      Berlin-clock (Mengenlehreuhr) lamp counts of a ticking clock as the key
//   frac       2x13 / 13x2 fractionation: each letter splits into a half-bit and a 1-of-13 part,
//              the bits are shifted along the row, and the parts are recombined
//   vhill      2x2 Hill cipher on VERTICAL letter pairs of a grid ("HILL" runs down the tableau)
//   vslide     Slidefair on vertical letter pairs
//   route      grid route transposition (K3-style rotations, snakes, spirals, the engraved layout)
//   skip       decimation ("every n-th letter")
//   columnar   keyword columnar transposition
//   interleave two systems on alternate letters
//   interrupted repeating key that restarts after each occurrence of a chosen letter
//   chainadd   key grown from a primer word by chain addition (the Gromark idea)
//   mtf        an existing cipher of this generator used as a step
//
// Text fields of the running-key layer accept sculpture presets: @K1PT, @K2PT,
// @K3PT, @K123PT, @K1CT, @K2CT, @K3CT, @K123CT, @TABLEAU, @TABLEAUCOLS, @MORSE,
// @KA, optionally with a start offset (@K3PT:120). Presets wrap around.
//
// randomKey(opts): generic keys by default (dictionary words, corpus text,
// grid widths 5-9), as the rest of this generator; with opts.theme the keys
// are the Kryptos setting (width 7, sculpture words and texts).
//
// Every scheme is a real invertible cipher: decrypt(encrypt(p)) == p.
// ============================================================================
(function (global) {
  'use strict';

  const L = global.CipherLib;
  const {
    CIPHERS, ALPHABET, onlyLetters, randInt, randChoice, keyedAlphabet26, pickDictionaryWord,
    pickDistinctLetterWord, keywordColumnRanks, orderFromRanks, columnarEncryptRaw, columnarDecryptRaw,
  } = L;

  // ---------------------------------------------------------------------
  // Sculpture material (all public: the engraved panels and the K1-K3 solutions)
  // ---------------------------------------------------------------------
  const KA = keyedAlphabet26('KRYPTOS');
  const T_ORIGIN = 'TUVWXYZABCDEFGHIJKLMNOPQRS'; // "T IS YOUR POSITION": the alphabet started at T
  const K1_CT = 'EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJYQTQUXQBQVYUVLLTREVJYQTMKYRDMFD';
  const K2_CT_ROWS = [
    'VFPJUDEEHZWETZYVGWHKKQETGFQJNCE', 'GGWHKK?DQMCPFQZDQMMIAGPFXHQRLG', 'TIMVMZJANQLVKQEDAGDVFRPJUNGEUNA',
    'QZGZLECGYUXUEENJTBJLBQCRTBJDFHRR', 'YIZETKZEMVDUFKSJHKFWHKUWQLSZFTI', 'HHDDDUVH?DWKBFUFPWNTDFIYCUQZERE',
    'EVLDKFEZMOQQJLTTUGSYQPFEUNLAVIDX', 'FLGGTEZ?FKZBSFDQVGOGIPUFXHHDRKF', 'FHQNTGPUAECNUVPDJMQCLQUMUNEDFQ',
    'ELZZVRRGKFFVOEEXBDMVPNFQXEZLGRE', 'DNQFMPNZGLFLPMRJQYALMGNUVPDXVKP', 'DQUMEBEDMHDAFMJGZNUPLGEWJLLAETG',
  ];
  const K3_CT = 'ENDYAHROHNLSRHEOCPTEOIBIDYSHNAIACHTNREYULDSLLSLLNOHSNOSMRWXMNETPRNGATIHNRARPESLNNELEBLPIIACAE'
    + 'WMTWNDITEENRAHCTENEUDRETNHAEOETFOLSEDTIWENHAEIOYTEYQHEENCTAYCREIFTBRSPAMHHEWENATAMATEGYEERLB'
    + 'TEEFOASFIOTUETUAEOTOARMAEERTNRTIBSEDDNIAAHTTMSTEWPIEROAGRIEWFEBAECTDDHILCEIHSITEGOEAOSDDRYDLORIT'
    + 'RKLMLEHAGTDHARDPNEOHMGFMFEUHEECDMRIPFEIMEHNLSSTTRTVDOHW';
  const K3_PT = 'SLOWLYDESPARATLYSLOWLYTHEREMAINSOFPASSAGEDEBRISTHATENCUMBEREDTHELOWERPARTOFTHEDOORWAYWASREMOVED'
    + 'WITHTREMBLINGHANDSIMADEATINYBREACHINTHEUPPERLEFTHANDCORNERANDTHENWIDENINGTHEHOLEALITTLEIINSERTED'
    + 'THECANDLEANDPEEREDINTHEHOTAIRESCAPINGFROMTHECHAMBERCAUSEDTHEFLAMETOFLICKERBUTPRESENTLYDETAILSOF'
    + 'THEROOMWITHINEMERGEDFROMTHEMISTXCANYOUSEEANYTHINGQ';
  // Quagmire III on the KRYPTOS alphabet, as K1 and K2 use it ('?' passes through and takes no key letter).
  function q3Decrypt(ct, keyword) {
    let out = '', j = 0;
    for (const ch of ct) {
      if (KA.indexOf(ch) < 0) continue;
      out += KA[(KA.indexOf(ch) - KA.indexOf(keyword[j % keyword.length]) + 26) % 26];
      j++;
    }
    return out;
  }
  const K2_CT_ENGRAVED = K2_CT_ROWS.join('');
  // The intended K2 (Sanborn, 2006): the S that enciphers the X before LAYER TWO was left off the sculpture.
  const K2_CT_INTENDED = K2_CT_ENGRAVED.slice(0, K2_CT_ENGRAVED.length - 8) + 'S' + K2_CT_ENGRAVED.slice(K2_CT_ENGRAVED.length - 8);
  const K1_PT = q3Decrypt(K1_CT, 'PALIMPSEST');
  const K2_PT = q3Decrypt(K2_CT_INTENDED, 'ABSCISSA');
  const TABLEAU_ROWS = [];
  for (let r = 0; r < 26; r++) { let row = ''; for (let c = 0; c < 30; c++) row += KA[(r + c) % 26]; TABLEAU_ROWS.push(row); }
  let tableauCols = '';
  for (let c = 0; c < 30; c++) for (let r = 0; r < 26; r++) tableauCols += TABLEAU_ROWS[r][c];
  const TEXTS = {
    K1PT: K1_PT, K2PT: K2_PT, K3PT: K3_PT, K123PT: K1_PT + K2_PT + K3_PT,
    K1CT: K1_CT, K2CT: onlyLetters(K2_CT_ENGRAVED), K3CT: K3_CT, K123CT: K1_CT + onlyLetters(K2_CT_ENGRAVED) + K3_CT,
    TABLEAU: TABLEAU_ROWS.join(''), TABLEAUCOLS: tableauCols,
    MORSE: 'VIRTUALLYINVISIBLEDIGETALINTERPRETATIUSHADOWFORCESLUCIDMEMORYTISYOURPOSITIONSOSRQ',
    KA,
  };
  const MASK_PRESETS = ['K1PT', 'K2PT', 'K3PT', 'K123PT', 'K1CT', 'K2CT', 'K3CT', 'K123CT', 'TABLEAU', 'TABLEAUCOLS', 'MORSE'];
  const THEME_WORDS = ['KRYPTOS', 'PALIMPSEST', 'ABSCISSA', 'BERLIN', 'CLOCK', 'BERLINCLOCK', 'EASTNORTHEAST', 'NORTHEAST',
    'SHADOW', 'FORCES', 'LUCID', 'MEMORY', 'DIGETAL', 'VIRTUALLY', 'INVISIBLE', 'POSITION', 'IQLUSION', 'UNDERGRUUND',
    'DESPARATLY', 'LAYERTWO', 'IDBYROWS', 'SANBORN', 'SCHEIDT', 'WEBSTER', 'LANGLEY', 'DYAHR', 'HILL',
    'LODESTONE', 'COMPASS', 'EGYPT', 'CARTER', 'WELTZEITUHR', 'URANIA', 'ILLUSION', 'MAGNETIC'];
  // Seven-letter words: KRYPTOS itself, the makers, and words of the K1-K3 plaintexts.
  const THEME_WORDS_7 = ['KRYPTOS', 'KRYPTOS', 'KRYPTOS', 'SANBORN', 'SCHEIDT', 'WEBSTER', 'LANGLEY', 'DIGETAL', 'COMPASS',
    'BETWEEN', 'SHADING', 'ABSENCE', 'TOTALLY', 'UNKNOWN', 'MESSAGE', 'DEGREES', 'MINUTES', 'SECONDS', 'SEVENTY',
    'REMAINS', 'PASSAGE', 'DOORWAY', 'REMOVED', 'CHAMBER', 'FLICKER', 'DETAILS', 'EMERGED'];
  const THEME_ALPHABETS = ['', '', 'KRYPTOS', 'KRYPTOS', 'KRYPTOS', T_ORIGIN, 'BERLINCLOCK', 'PALIMPSEST', 'ABSCISSA', 'EASTNORTHEAST'];

  // ---------------------------------------------------------------------
  // Small helpers
  // ---------------------------------------------------------------------
  const alphOf = (kw) => (kw ? keyedAlphabet26(kw) : ALPHABET);
  function indexMap(alph) { const m = new Int8Array(26); for (let i = 0; i < 26; i++) m[alph.charCodeAt(i) - 65] = i; return m; }
  const code = (s, i) => s.charCodeAt(i) - 65;
  const encVal = (mode, p, k) => (mode === 'beau' ? (k - p + 26) % 26 : mode === 'var' ? (p - k + 26) % 26 : (p + k) % 26);
  const decVal = (mode, c, k) => (mode === 'beau' ? (k - c + 26) % 26 : mode === 'var' ? (c + k) % 26 : (c - k + 26) % 26);
  function parseMode(raw) {
    const s = String(raw == null ? '' : raw).trim().toLowerCase();
    if (!s || /^vig/.test(s) || s === 'v') return 'vig';
    if (/^var/.test(s) || s === 'vb') return 'var';
    if (/^b/.test(s)) return 'beau';
    throw new Error('Tableau rule must be vig, beau or var.');
  }
  function parseIntIn(raw, name, lo, hi) {
    const s = String(raw == null ? '' : raw).trim();
    const n = /^-?\d+$/.test(s) ? parseInt(s, 10) : NaN;
    if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(`${name} must be an integer from ${lo} to ${hi}.`);
    return n;
  }
  function parseWord(raw, name) { const w = onlyLetters(raw); if (!w) throw new Error(`${name} must not be empty.`); return w; }
  const gcd = (a, b) => (b ? gcd(b, a % b) : a);
  function wordOfLength(len, theme) {
    if (len <= 1) return ALPHABET[randInt(0, 25)];
    if (theme) {
      const pool = (len === 7 ? THEME_WORDS_7 : THEME_WORDS.filter((w) => w.length === len));
      if (pool.length) return randChoice(pool);
      let w = randChoice(THEME_WORDS); while (w.length < len) w += randChoice(THEME_WORDS);
      return w.slice(0, len);
    }
    let w = pickDictionaryWord(len, len);
    while (w.length < len) w += pickDictionaryWord(3, 10);
    return w.slice(0, len);
  }
  const randomAlphKeyword = (o) => (o.theme ? randChoice(THEME_ALPHABETS) : (Math.random() < 0.5 ? '' : pickDictionaryWord(5, 10)));
  const randomMode = (modes) => randChoice(modes || ['vig', 'vig', 'beau', 'var']);
  const ALPH_FIELD = { name: 'alph', label: 'Alphabet keyword (blank = A-Z; 26 letters = that alphabet)', type: 'text', placeholder: 'e.g. KRYPTOS' };
  const MODE_FIELD = { name: 'mode', label: 'Tableau rule: vig (C=P+K), beau (C=K-P) or var (C=P-K)', type: 'text', placeholder: 'vig' };

  // Generic position-by-position tableau cipher; keyAt(i, srcIdx, outIdx) gives the key letter's index.
  function tableauEnc(text, alphKw, mode, keyAt) {
    const alph = alphOf(alphKw), m = indexMap(alph), n = text.length;
    const p = new Int8Array(n), c = new Int8Array(n);
    let out = '';
    for (let i = 0; i < n; i++) {
      p[i] = m[code(text, i)];
      c[i] = encVal(mode, p[i], keyAt(i, p, c, m));
      out += alph[c[i]];
    }
    return out;
  }
  function tableauDec(text, alphKw, mode, keyAt) {
    const alph = alphOf(alphKw), m = indexMap(alph), n = text.length;
    const p = new Int8Array(n), c = new Int8Array(n);
    let out = '';
    for (let i = 0; i < n; i++) {
      c[i] = m[code(text, i)];
      p[i] = decVal(mode, c[i], keyAt(i, p, c, m));
      out += alph[p[i]];
    }
    return out;
  }

  // =====================================================================
  // LAYERS. Each: { kind, title, fields, random(o), parse(values), toValues(key), info(key), enc, dec }
  //   o = { ptLength, theme, width (the pipeline's shared grid width) }
  // =====================================================================

  // --- repeating key --------------------------------------------------
  function periodic(cfg) {
    cfg = cfg || {};
    return {
      kind: 'periodic', title: cfg.title || 'repeating key',
      fields: [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. KRYPTOS' }, ALPH_FIELD, MODE_FIELD],
      random(o) {
        const len = cfg.len === 'width' ? o.width : (o.theme ? randChoice(THEME_WORDS).length : randInt(4, 10));
        let alph = randomAlphKeyword(o);
        if (cfg.keyed && !alph) alph = o.theme ? 'KRYPTOS' : pickDictionaryWord(5, 10);
        return { keyword: wordOfLength(len, o.theme), alph, mode: randomMode(cfg.modes) };
      },
      parse(v) { return { keyword: parseWord(v.keyword, 'Keyword'), alph: onlyLetters(v.alph), mode: parseMode(v.mode) }; },
      toValues(k) { return { keyword: k.keyword, alph: k.alph, mode: k.mode }; },
      info(k) { return `key=${k.keyword} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { const kw = k.keyword, L2 = kw.length; return tableauEnc(t, k.alph, k.mode, (i, p, c, m) => m[code(kw, i % L2)]); },
      dec(t, k) { const kw = k.keyword, L2 = kw.length; return tableauDec(t, k.alph, k.mode, (i, p, c, m) => m[code(kw, i % L2)]); },
    };
  }

  // --- running key / mask ---------------------------------------------
  function resolveKeyText(raw) {
    const s = String(raw == null ? '' : raw).trim();
    const mm = /^@([A-Za-z0-9]+)(?::(\d+))?$/.exec(s);
    if (mm) {
      const name = mm[1].toUpperCase();
      if (!TEXTS[name]) throw new Error(`Unknown preset @${name} (known: ${Object.keys(TEXTS).map((x) => '@' + x).join(', ')}).`);
      return { preset: name, offset: mm[2] ? parseInt(mm[2], 10) % TEXTS[name].length : 0 };
    }
    return { text: parseWord(s, 'Key text') };
  }
  function keyTextLetter(k, i) {
    if (k.preset) { const t = TEXTS[k.preset]; return t.charCodeAt((k.offset + i) % t.length) - 65; }
    if (i >= k.text.length) throw new Error('Running key text is shorter than the message.');
    return k.text.charCodeAt(i) - 65;
  }
  const keyTextLabel = (k) => (k.preset ? `@${k.preset}:${k.offset}` : k.text);
  function running(cfg) {
    cfg = cfg || {};
    return {
      kind: 'running', title: cfg.title || 'running-key mask',
      fields: [{ name: 'keyText', label: 'Mask text (at least as long as the message), or a preset such as @K3PT:120', type: 'textarea', placeholder: 'a long passage, or @K1PT, @K2PT, @K3PT, @K123CT, @TABLEAU, @MORSE ...' }, ALPH_FIELD, MODE_FIELD],
      random(o) {
        let src;
        if (o.theme) { const preset = randChoice(cfg.presets || MASK_PRESETS); src = { preset, offset: randInt(0, TEXTS[preset].length - 1) }; }
        else src = { text: CIPHERS.running_key.randomKey({ ptLength: o.ptLength || 97 }).key.keyText };
        return Object.assign(src, { alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) });
      },
      parse(v) { return Object.assign(resolveKeyText(v.keyText), { alph: onlyLetters(v.alph), mode: parseMode(v.mode) }); },
      toValues(k) { return { keyText: keyTextLabel(k), alph: k.alph, mode: k.mode }; },
      info(k) { return `mask=${keyTextLabel(k)} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, (i, p, c, m) => m[keyTextLetter(k, i)]); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, (i, p, c, m) => m[keyTextLetter(k, i)]); },
    };
  }

  // --- autokey on a grid ------------------------------------------------
  // The message is written in rows as wide as the primer. Each letter's key is the
  // letter one row up (the ciphertext letter for 'ct', the plaintext letter for 'pt');
  // the first row is keyed by the primer. With leftCol >= 0 that one column is keyed by
  // its left-hand neighbour instead (the letter just before it), a two-dimensional feedback.
  function autokey(cfg) {
    cfg = cfg || {};
    const fb = cfg.feedback || 'ct';
    const fields = [{ name: 'primer', label: `Primer (its length is the grid width; ${fb === 'ct' ? 'ciphertext' : 'plaintext'} feedback)`, type: 'text', placeholder: 'e.g. KRYPTOS' }, ALPH_FIELD, MODE_FIELD];
    if (cfg.left) fields.push({ name: 'leftCol', label: 'Column keyed by its left neighbour (1 = first column; 0 = none)', type: 'number', min: 0, max: 40 });
    const keyAt = (k) => {
      const pr = k.primer, w = pr.length, lc = k.leftCol;
      return (i, p, c, m) => {
        if (i < w) return m[code(pr, i)];
        const src = fb === 'ct' ? c : p;
        return (lc >= 0 && i % w === lc) ? src[i - 1] : src[i - w];
      };
    };
    return {
      kind: `autokey-${fb}${cfg.left ? '-2d' : ''}`, title: cfg.title || `${fb === 'ct' ? 'ciphertext' : 'plaintext'} autokey${cfg.left ? ', one column keyed from the left' : ''}`,
      fields,
      random(o) {
        const w = cfg.lag || o.width;
        return { primer: wordOfLength(w, o.theme), alph: randomAlphKeyword(o), mode: randomMode(cfg.modes), leftCol: cfg.left && w > 1 ? randInt(1, w - 1) : -1 };
      },
      parse(v) {
        const primer = parseWord(v.primer, 'Primer');
        const lc = cfg.left ? parseIntIn(v.leftCol === '' || v.leftCol == null ? '0' : v.leftCol, 'Left-keyed column', 0, primer.length) : 0;
        return { primer, alph: onlyLetters(v.alph), mode: parseMode(v.mode), leftCol: lc - 1 };
      },
      toValues(k) { const v = { primer: k.primer, alph: k.alph, mode: k.mode }; if (cfg.left) v.leftCol = String(k.leftCol + 1); return v; },
      info(k) { return `primer=${k.primer} alph=${k.alph || 'AZ'} ${k.mode}${cfg.left ? ` leftcol=${k.leftCol + 1}` : ''}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, keyAt(k)); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, keyAt(k)); },
    };
  }

  // --- tableau overlay: a progressive key read off a keyed tableau under the message grid ----
  // key letter index = start + across*(column) + down*(row); across = down = 1 is a message
  // grid laid straight onto the engraved tableau.
  function tableau(cfg) {
    cfg = cfg || {};
    const keyAt = (k) => (i) => (((k.start + k.across * (i % k.width) + k.down * Math.floor(i / k.width)) % 26) + 26) % 26;
    return {
      kind: 'tableau', title: cfg.title || 'tableau overlay (progressive key)',
      fields: [
        { name: 'width', label: 'Grid width', type: 'number', min: 1, max: 400 },
        { name: 'start', label: 'Starting key letter number (0-25)', type: 'number', min: 0, max: 25 },
        { name: 'across', label: 'Key step per column (0-25)', type: 'number', min: 0, max: 25 },
        { name: 'down', label: 'Key step per row (0-25)', type: 'number', min: 0, max: 25 },
        ALPH_FIELD, MODE_FIELD],
      random(o) {
        if (cfg.rows) return { width: o.width, start: 0, across: 0, down: randInt(1, 25), alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) };
        if (o.theme) return { width: randChoice([7, 7, 7, 31, 30]), start: randInt(0, 25), across: 1, down: randChoice([1, 1, 1, 0, 25, 7]), alph: randChoice(['KRYPTOS', 'KRYPTOS', '']), mode: randomMode(cfg.modes) };
        return { width: randInt(5, 12), start: randInt(0, 25), across: randChoice([0, 1, 1, 1, 2, 25]), down: randInt(1, 25), alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) };
      },
      parse(v) {
        return { width: parseIntIn(v.width, 'Grid width', 1, 400), start: parseIntIn(v.start, 'Starting key letter', 0, 25), across: parseIntIn(v.across, 'Key step per column', 0, 25),
          down: parseIntIn(v.down, 'Key step per row', 0, 25), alph: onlyLetters(v.alph), mode: parseMode(v.mode) };
      },
      toValues(k) { return { width: String(k.width), start: String(k.start), across: String(k.across), down: String(k.down), alph: k.alph, mode: k.mode }; },
      info(k) { return `width=${k.width} start=${k.start} across=${k.across} down=${k.down} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, keyAt(k)); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, keyAt(k)); },
    };
  }

  // --- Berlin clock keystream -------------------------------------------
  // The Mengenlehreuhr shows the time as lit lamps: one row of 5-hour lamps, one of
  // 1-hour lamps, one of 5-minute lamps, one of 1-minute lamps. The key for letter i is
  // the number of lamps lit at start + i*tick minutes (0-22).
  const lamps = (minuteOfDay) => { const h = Math.floor(minuteOfDay / 60) % 24, m = minuteOfDay % 60; return Math.floor(h / 5) + (h % 5) + Math.floor(m / 5) + (m % 5); };
  function clock(cfg) {
    cfg = cfg || {};
    const keyAt = (k) => (i) => lamps((((k.hour * 60 + k.minute + i * k.tick) % 1440) + 1440) % 1440);
    return {
      kind: 'clock', title: cfg.title || 'Berlin-clock keystream',
      fields: [
        { name: 'hour', label: 'Start hour (0-23)', type: 'number', min: 0, max: 23 },
        { name: 'minute', label: 'Start minute (0-59)', type: 'number', min: 0, max: 59 },
        { name: 'tick', label: 'Minutes per letter (1-720)', type: 'number', min: 1, max: 720 },
        ALPH_FIELD, MODE_FIELD],
      random(o) { return { hour: randInt(0, 23), minute: randInt(0, 59), tick: randChoice([1, 1, 1, 5, 7, 15, 60, 61]), alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) }; },
      parse(v) { return { hour: parseIntIn(v.hour, 'Start hour', 0, 23), minute: parseIntIn(v.minute, 'Start minute', 0, 59), tick: parseIntIn(v.tick, 'Minutes per letter', 1, 720), alph: onlyLetters(v.alph), mode: parseMode(v.mode) }; },
      toValues(k) { return { hour: String(k.hour), minute: String(k.minute), tick: String(k.tick), alph: k.alph, mode: k.mode }; },
      info(k) { return `start=${String(k.hour).padStart(2, '0')}:${String(k.minute).padStart(2, '0')} tick=${k.tick} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, keyAt(k)); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, keyAt(k)); },
    };
  }

  // --- interrupted repeating key ------------------------------------------
  // A repeating key that goes back to its first letter after each occurrence of a chosen
  // letter, in the plaintext (on = pt) or in the ciphertext (on = ct): a textbook way of
  // hiding the period of a short key.
  function interrupted(cfg) {
    cfg = cfg || {};
    const keyAt = (k) => {
      let pos = 0;
      return (i, p, c, m) => {
        if (i > 0) pos = (k.on === 'ct' ? c[i - 1] : p[i - 1]) === m[code(k.letter, 0)] ? 0 : pos + 1;
        return m[code(k.keyword, pos % k.keyword.length)];
      };
    };
    return {
      kind: 'interrupted', title: cfg.title || 'interrupted repeating key',
      fields: [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. KRYPTOS' },
        { name: 'letter', label: 'Interrupting letter (the key restarts after it)', type: 'text', placeholder: 'e.g. T' },
        { name: 'on', label: 'Watch the plaintext (pt) or the ciphertext (ct)', type: 'text', placeholder: 'pt' },
        ALPH_FIELD, MODE_FIELD],
      random(o) {
        const len = cfg.len === 'width' ? o.width : (o.theme ? randChoice(THEME_WORDS).length : randInt(4, 10));
        const on = Math.random() < 0.5 ? 'pt' : 'ct';
        let alph = randomAlphKeyword(o);
        if (cfg.keyed && !alph) alph = o.theme ? 'KRYPTOS' : pickDictionaryWord(5, 10);
        return { keyword: wordOfLength(len, o.theme), letter: on === 'pt' ? randChoice('ETAOINSRHT'.split('')) : ALPHABET[randInt(0, 25)], on, alph, mode: randomMode(cfg.modes) };
      },
      parse(v) {
        const letter = onlyLetters(v.letter); if (letter.length !== 1) throw new Error('Interrupting letter must be one letter.');
        const on = String(v.on == null ? '' : v.on).trim().toLowerCase() || 'pt'; if (on !== 'pt' && on !== 'ct') throw new Error('Watch must be pt or ct.');
        return { keyword: parseWord(v.keyword, 'Keyword'), letter, on, alph: onlyLetters(v.alph), mode: parseMode(v.mode) };
      },
      toValues(k) { return { keyword: k.keyword, letter: k.letter, on: k.on, alph: k.alph, mode: k.mode }; },
      info(k) { return `key=${k.keyword} restart after ${k.on === 'ct' ? 'ciphertext' : 'plaintext'} ${k.letter} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, keyAt(k)); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, keyAt(k)); },
    };
  }

  // --- chain-addition key ---------------------------------------------------
  // The key starts as a short primer and continues by adding its own earlier terms:
  // term n = term (n - w) + term (n - w + 1), in base 10 (as in the ACA Gromark) or 26.
  // Easy to remember and to run by hand, and it never repeats with a short period.
  function chainadd(cfg) {
    cfg = cfg || {};
    const stream = (k, n) => {
      const w = k.primer.length, s = new Int8Array(Math.max(n, w));
      for (let i = 0; i < w; i++) s[i] = code(k.primer, i) % k.base;
      for (let i = w; i < n; i++) s[i] = (s[i - w] + s[i - w + 1]) % k.base;
      return s;
    };
    return {
      kind: 'chainadd', title: cfg.title || 'chain-addition key',
      fields: [{ name: 'primer', label: 'Primer word (2 or more letters; A=0, B=1 ...)', type: 'text', placeholder: 'e.g. KRYPTOS' },
        { name: 'base', label: 'Arithmetic base: 10 (digits) or 26 (letters)', type: 'number', min: 10, max: 26 },
        ALPH_FIELD, MODE_FIELD],
      random(o) {
        const len = Math.max(2, cfg.len === 'width' ? o.width : (o.theme ? randChoice(THEME_WORDS).length : randInt(4, 10)));
        return { primer: wordOfLength(len, o.theme), base: randChoice([10, 26]), alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) };
      },
      parse(v) {
        const primer = parseWord(v.primer, 'Primer'); if (primer.length < 2) throw new Error('Primer must have at least 2 letters.');
        const base = parseIntIn(v.base, 'Base', 10, 26); if (base !== 10 && base !== 26) throw new Error('Base must be 10 or 26.');
        return { primer, base, alph: onlyLetters(v.alph), mode: parseMode(v.mode) };
      },
      toValues(k) { return { primer: k.primer, base: String(k.base), alph: k.alph, mode: k.mode }; },
      info(k) { return `primer=${k.primer} base=${k.base} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { const s = stream(k, t.length); return tableauEnc(t, k.alph, k.mode, (i) => s[i]); },
      dec(t, k) { const s = stream(k, t.length); return tableauDec(t, k.alph, k.mode, (i) => s[i]); },
    };
  }

  // --- monoalphabetic substitution ---------------------------------------
  function mono() {
    return {
      kind: 'mono', title: 'keyword substitution',
      fields: [{ name: 'alph', label: 'Cipher alphabet keyword', type: 'text', placeholder: 'e.g. KRYPTOS' }],
      random(o) { return { alph: o.theme ? randChoice(THEME_WORDS) : pickDictionaryWord(5, 10) }; },
      parse(v) { return { alph: parseWord(v.alph, 'Alphabet keyword') }; },
      toValues(k) { return { alph: k.alph }; },
      info(k) { return `alph=${k.alph}`; },
      enc(t, k) { const a = alphOf(k.alph); let o = ''; for (let i = 0; i < t.length; i++) o += a[code(t, i)]; return o; },
      dec(t, k) { const m = indexMap(alphOf(k.alph)); let o = ''; for (let i = 0; i < t.length; i++) o += ALPHABET[m[code(t, i)]]; return o; },
    };
  }

  // --- transpositions -----------------------------------------------------
  function applyPerm(t, perm) { let o = ''; for (let i = 0; i < perm.length; i++) o += t[perm[i]]; return o; }       // out[i] = t[perm[i]]
  function applyPermInv(t, perm) { const a = new Array(perm.length); for (let i = 0; i < perm.length; i++) a[perm[i]] = t[i]; return a.join(''); }

  function columnar(cfg) {
    cfg = cfg || {};
    return {
      kind: 'columnar', title: 'columnar transposition',
      fields: [{ name: 'keyword', label: 'Column keyword', type: 'text', placeholder: 'e.g. KRYPTOS' }],
      random(o) {
        if (o.theme) return { keyword: randChoice(THEME_WORDS_7) };
        if (cfg.len === 'width') return { keyword: pickDistinctLetterWord(o.width, o.width) || wordOfLength(o.width, false) };
        return { keyword: pickDistinctLetterWord(5, 9) };
      },
      parse(v) { const k = parseWord(v.keyword, 'Column keyword'); if (k.length < 2) throw new Error('Column keyword needs at least 2 letters.'); return { keyword: k }; },
      toValues(k) { return { keyword: k.keyword }; },
      info(k) { return `columns=${k.keyword}`; },
      enc(t, k) { return columnarEncryptRaw(t, orderFromRanks(keywordColumnRanks(k.keyword))); },
      dec(t, k) { return columnarDecryptRaw(t, orderFromRanks(keywordColumnRanks(k.keyword))); },
    };
  }

  // Grid routes. The message sits in rows of `width`, after `offset` empty cells (so the
  // engraved K4 layout is width 31, offset 27). The route lists the cells in reading order.
  const ROUTES = {
    cols_down: 'columns left to right, each top to bottom',
    cols_up: 'columns left to right, each bottom to top (grid turned a quarter clockwise)',
    cols_down_rtl: 'columns right to left, each top to bottom (grid turned a quarter anticlockwise)',
    cols_up_rtl: 'columns right to left, each bottom to top',
    snake_cols: 'columns left to right, alternately down and up',
    snake_rows: 'rows top to bottom, alternately left-to-right and right-to-left',
    rows_rtl: 'rows top to bottom, each right to left',
    rows_up: 'rows bottom to top, each left to right',
    spiral: 'clockwise spiral inward from the top-left corner',
    diag: 'anti-diagonals from the top-left corner',
  };
  const ROUTE_NAMES = Object.keys(ROUTES);
  function routeCells(route, rows, w) {
    const cells = [];
    const push = (r, c) => cells.push(r * w + c);
    if (route === 'cols_down') for (let c = 0; c < w; c++) for (let r = 0; r < rows; r++) push(r, c);
    else if (route === 'cols_up') for (let c = 0; c < w; c++) for (let r = rows - 1; r >= 0; r--) push(r, c);
    else if (route === 'cols_down_rtl') for (let c = w - 1; c >= 0; c--) for (let r = 0; r < rows; r++) push(r, c);
    else if (route === 'cols_up_rtl') for (let c = w - 1; c >= 0; c--) for (let r = rows - 1; r >= 0; r--) push(r, c);
    else if (route === 'snake_cols') for (let c = 0; c < w; c++) { if (c % 2 === 0) for (let r = 0; r < rows; r++) push(r, c); else for (let r = rows - 1; r >= 0; r--) push(r, c); }
    else if (route === 'snake_rows') for (let r = 0; r < rows; r++) { if (r % 2 === 0) for (let c = 0; c < w; c++) push(r, c); else for (let c = w - 1; c >= 0; c--) push(r, c); }
    else if (route === 'rows_rtl') for (let r = 0; r < rows; r++) for (let c = w - 1; c >= 0; c--) push(r, c);
    else if (route === 'rows_up') for (let r = rows - 1; r >= 0; r--) for (let c = 0; c < w; c++) push(r, c);
    else if (route === 'spiral') {
      let top = 0, bot = rows - 1, left = 0, right = w - 1;
      while (top <= bot && left <= right) {
        for (let c = left; c <= right; c++) push(top, c);
        for (let r = top + 1; r <= bot; r++) push(r, right);
        if (top < bot) for (let c = right - 1; c >= left; c--) push(bot, c);
        if (left < right) for (let r = bot - 1; r > top; r--) push(r, left);
        top++; bot--; left++; right--;
      }
    } else if (route === 'diag') {
      for (let s = 0; s <= rows + w - 2; s++) for (let r = 0; r < rows; r++) { const c = s - r; if (c >= 0 && c < w) push(r, c); }
    } else throw new Error(`Unknown route ${route}.`);
    return cells;
  }
  function routePerm(n, k) {
    const w = k.width, off = k.offset % w, rows = Math.ceil((off + n) / w);
    const perm = [];
    for (const cell of routeCells(k.route, rows, w)) { const j = cell - off; if (j >= 0 && j < n) perm.push(j); }
    return perm;
  }
  function route(cfg) {
    cfg = cfg || {};
    return {
      kind: 'route', title: cfg.title || 'grid route transposition',
      fields: [
        { name: 'width', label: 'Grid width', type: 'number', min: 1, max: 400 },
        { name: 'offset', label: 'Empty cells before the first letter (0 = none)', type: 'number', min: 0, max: 400 },
        { name: 'route', label: `Route: ${ROUTE_NAMES.join(', ')}`, type: 'text', placeholder: 'cols_down' },
        { name: 'direction', label: 'Direction: read (write in rows, read along the route) or write (write along the route, read in rows)', type: 'text', placeholder: 'read' },
      ],
      random(o) {
        if (cfg.fixed) return { width: o.width, offset: 0, route: cfg.fixed.route, inverse: !!cfg.fixed.inverse };
        if (o.theme) { const width = randChoice([7, 7, 7, 14, 31]); return { width, offset: width === 31 ? 27 : 0, route: randChoice(ROUTE_NAMES), inverse: Math.random() < 0.5 }; }
        return { width: randInt(4, 14), offset: 0, route: randChoice(ROUTE_NAMES), inverse: Math.random() < 0.5 };
      },
      parse(v) {
        const r = String(v.route || '').trim().toLowerCase();
        if (!ROUTES[r]) throw new Error(`Route must be one of: ${ROUTE_NAMES.join(', ')}.`);
        const d = String(v.direction || 'read').trim().toLowerCase();
        if (!/^(read|write)$/.test(d)) throw new Error('Direction must be read or write.');
        return { width: parseIntIn(v.width, 'Grid width', 1, 400), offset: parseIntIn(v.offset === '' || v.offset == null ? '0' : v.offset, 'Offset', 0, 400), route: r, inverse: d === 'write' };
      },
      toValues(k) { return { width: String(k.width), offset: String(k.offset), route: k.route, direction: k.inverse ? 'write' : 'read' }; },
      info(k) { return `width=${k.width}${k.offset ? ` offset=${k.offset}` : ''} ${k.route} ${k.inverse ? 'write' : 'read'}`; },
      enc(t, k) { const p = routePerm(t.length, k); return k.inverse ? applyPermInv(t, p) : applyPerm(t, p); },
      dec(t, k) { const p = routePerm(t.length, k); return k.inverse ? applyPerm(t, p) : applyPermInv(t, p); },
    };
  }

  // Decimation: take every `step`-th letter, wrapping; when a walk closes, start again at
  // the first unused letter (so any step works for any length).
  function skipPerm(n, k) {
    const used = new Uint8Array(n), perm = [];
    let pos = k.start % n;
    for (let done = 0; done < n; done++) {
      if (used[pos]) { pos = 0; while (used[pos]) pos++; }
      used[pos] = 1; perm.push(pos);
      pos = (pos + k.step) % n;
    }
    return perm;
  }
  function skip() {
    return {
      kind: 'skip', title: 'decimation (every n-th letter)',
      fields: [{ name: 'step', label: 'Step', type: 'number', min: 1, max: 5000 }, { name: 'start', label: 'Starting letter (0 = the first)', type: 'number', min: 0, max: 5000 }],
      random(o) { const n = o.ptLength || 97; return { step: o.theme ? randChoice([7, 7, 7, 14, 21, 31, 49]) : randInt(2, Math.max(2, n - 2)), start: Math.random() < 0.5 ? 0 : randInt(0, Math.max(0, n - 1)) }; },
      parse(v) { return { step: parseIntIn(v.step, 'Step', 1, 5000), start: parseIntIn(v.start === '' || v.start == null ? '0' : v.start, 'Starting letter', 0, 5000) }; },
      toValues(k) { return { step: String(k.step), start: String(k.start) }; },
      info(k) { return `step=${k.step} start=${k.start}`; },
      enc(t, k) { return t.length ? applyPerm(t, skipPerm(t.length, k)) : t; },
      dec(t, k) { return t.length ? applyPermInv(t, skipPerm(t.length, k)) : t; },
    };
  }

  // --- 2x13 fractionation ("change the language base") -------------------------
  // The keyed alphabet is written into a 2x13 grid (two rows of 13) or a 13x2 grid (13 rows
  // of 2). A letter is then a half-bit (which of its 2 lines) and a 1-of-13 part. The bits
  // are moved `shift` places along each row of `width` letters (0 = the whole message as
  // one row) and recombined with the 13-parts left in place, so every ciphertext letter is
  // either its plaintext letter or that letter's partner in the grid.
  function frac(cfg) {
    cfg = cfg || {};
    function parts(k) {
      const alph = alphOf(k.alph), m = indexMap(alph), wide = k.shape !== '13x2';
      return { alph, bit: (ch) => (wide ? Math.floor(m[ch] / 13) : m[ch] % 2), part: (ch) => (wide ? m[ch] % 13 : Math.floor(m[ch] / 2)),
        letter: (b, q) => (wide ? alph[b * 13 + q] : alph[q * 2 + b]) };
    }
    function src(i, n, k) {
      const w = k.width > 0 ? k.width : n, r0 = Math.floor(i / w) * w, len = Math.min(w, n - r0);
      return r0 + ((i - r0 + k.shift) % len);
    }
    return {
      kind: 'frac', title: cfg.title || '2x13 fractionation',
      fields: [
        { name: 'alph', label: 'Grid alphabet keyword (blank = A-Z)', type: 'text', placeholder: 'e.g. KRYPTOS' },
        { name: 'shape', label: 'Grid shape: 2x13 or 13x2', type: 'text', placeholder: '2x13' },
        { name: 'width', label: 'Row width for the shift (0 = whole message)', type: 'number', min: 0, max: 400 },
        { name: 'shift', label: 'Places each half-bit moves along its row', type: 'number', min: 1, max: 400 },
      ],
      random(o) {
        const width = cfg.width === 'shared' ? o.width : (o.theme ? randChoice([7, 7, 0]) : randChoice([0, randInt(4, 12)]));
        const span = width > 0 ? width : (o.ptLength || 97);
        return { alph: o.theme ? randChoice(['KRYPTOS', 'KRYPTOS', 'PALIMPSEST', 'ABSCISSA', '']) : (Math.random() < 0.3 ? '' : pickDictionaryWord(5, 10)),
          shape: randChoice(['2x13', '13x2']), width, shift: randInt(1, Math.max(1, Math.min(span - 1, o.theme ? 3 : span - 1))) };
      },
      parse(v) {
        const shape = String(v.shape || '2x13').trim().toLowerCase();
        if (!/^(2x13|13x2)$/.test(shape)) throw new Error('Grid shape must be 2x13 or 13x2.');
        return { alph: onlyLetters(v.alph), shape, width: parseIntIn(v.width === '' || v.width == null ? '0' : v.width, 'Row width', 0, 400), shift: parseIntIn(v.shift, 'Shift', 1, 400) };
      },
      toValues(k) { return { alph: k.alph, shape: k.shape, width: String(k.width), shift: String(k.shift) }; },
      info(k) { return `grid=${k.shape}/${k.alph || 'AZ'} width=${k.width} shift=${k.shift}`; },
      enc(t, k) {
        const g = parts(k), n = t.length; let o = '';
        for (let i = 0; i < n; i++) o += g.letter(g.bit(code(t, src(i, n, k))), g.part(code(t, i)));
        return o;
      },
      dec(t, k) {
        const g = parts(k), n = t.length, bits = new Int8Array(n);
        for (let i = 0; i < n; i++) bits[src(i, n, k)] = g.bit(code(t, i));
        let o = '';
        for (let i = 0; i < n; i++) o += g.letter(bits[i], g.part(code(t, i)));
        return o;
      },
    };
  }

  // --- vertical digraphs --------------------------------------------------------
  // The message is written in rows of `width`; rows are taken two at a time and each
  // letter is paired with the letter directly below it. A letter with no partner (a
  // short last row, or an odd row left over) is enciphered alone.
  function vpairs(n, w, each, single) {
    for (let i = 0; i < n; i++) {
      const row = Math.floor(i / w);
      if (row % 2 === 0) { if (i + w < n) each(i, i + w, i % w); else single(i, i % w); }
    }
  }
  const HILL_UNITS = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
  const HILL_INV = { 1: 1, 3: 9, 5: 21, 7: 15, 9: 3, 11: 19, 15: 7, 17: 23, 19: 11, 21: 5, 23: 17, 25: 25 };
  function vhill(cfg) {
    cfg = cfg || {};
    const det = (k) => (((k.a * k.d - k.b * k.c) % 26) + 26) % 26;
    return {
      kind: 'vhill', title: cfg.title || 'Hill 2x2 on vertical pairs',
      fields: [
        { name: 'width', label: 'Grid width', type: 'number', min: 1, max: 400 },
        { name: 'matrix', label: 'Matrix a,b,c,d (upper letter x, lower letter y -> ax+by, cx+dy)', type: 'text', placeholder: 'e.g. 3,7,2,5' },
        { name: 'tail', label: 'Shift for unpaired letters (0-25)', type: 'number', min: 0, max: 25 },
      ],
      random(o) {
        const width = cfg.width === 'shared' ? o.width : (o.theme ? randChoice([7, 7, 7, 21, 21, 14, 31]) : randInt(4, 31));
        for (;;) {
          const k = { width, a: randInt(0, 25), b: randInt(0, 25), c: randInt(0, 25), d: randInt(0, 25), tail: randInt(0, 25) };
          if (HILL_INV[det(k)] && k.b !== 0 && k.c !== 0) return k;
        }
      },
      parse(v) {
        const s = String(v.matrix || '').trim();
        if (!/^\d+([\s,]+\d+){3}$/.test(s)) throw new Error('Matrix must be four numbers 0-25, e.g. 3,7,2,5.');
        const [a, b, c, d] = s.split(/[\s,]+/).map((x) => parseInt(x, 10) % 26);
        const k = { width: parseIntIn(v.width, 'Grid width', 1, 400), a, b, c, d, tail: parseIntIn(v.tail === '' || v.tail == null ? '0' : v.tail, 'Tail shift', 0, 25) };
        if (!HILL_INV[det(k)]) throw new Error('The matrix is not invertible mod 26 (its determinant must be odd and not a multiple of 13).');
        return k;
      },
      toValues(k) { return { width: String(k.width), matrix: `${k.a},${k.b},${k.c},${k.d}`, tail: String(k.tail) }; },
      info(k) { return `width=${k.width} matrix=${k.a}.${k.b}.${k.c}.${k.d} tail=${k.tail}`; },
      enc(t, k) {
        const n = t.length, o = new Array(n);
        vpairs(n, k.width, (i, j) => { const x = code(t, i), y = code(t, j); o[i] = ALPHABET[(k.a * x + k.b * y) % 26]; o[j] = ALPHABET[(k.c * x + k.d * y) % 26]; },
          (i) => { o[i] = ALPHABET[(code(t, i) + k.tail) % 26]; });
        return o.join('');
      },
      dec(t, k) {
        const n = t.length, o = new Array(n), di = HILL_INV[det(k)];
        const ia = (k.d * di) % 26, ib = ((26 - k.b) * di) % 26, ic = ((26 - k.c) * di) % 26, id = (k.a * di) % 26;
        vpairs(n, k.width, (i, j) => { const x = code(t, i), y = code(t, j); o[i] = ALPHABET[(ia * x + ib * y) % 26]; o[j] = ALPHABET[(ic * x + id * y) % 26]; },
          (i) => { o[i] = ALPHABET[(code(t, i) - k.tail + 26) % 26]; });
        return o.join('');
      },
    };
  }
  // Slidefair on vertical pairs: with key letter k for the column, the upper letter p1 and
  // lower letter p2 become (p2 - k, p1 + k); when that would leave them unchanged
  // (p2 - p1 = k) both move one place on instead.
  function vslide(cfg) {
    cfg = cfg || {};
    return {
      kind: 'vslide', title: cfg.title || 'Slidefair on vertical pairs',
      fields: [{ name: 'width', label: 'Grid width', type: 'number', min: 1, max: 400 }, { name: 'keyword', label: 'Keyword (one letter per column, repeating)', type: 'text', placeholder: 'e.g. KRYPTOS' }, ALPH_FIELD],
      random(o) {
        const width = cfg.width === 'shared' ? o.width : (o.theme ? randChoice([7, 7, 7, 21, 21, 14, 31]) : randInt(4, 31));
        return { width, keyword: o.theme ? (width % 7 === 0 ? randChoice(THEME_WORDS_7) : randChoice(THEME_WORDS)) : pickDictionaryWord(4, 10), alph: randomAlphKeyword(o) };
      },
      parse(v) { return { width: parseIntIn(v.width, 'Grid width', 1, 400), keyword: parseWord(v.keyword, 'Keyword'), alph: onlyLetters(v.alph) }; },
      toValues(k) { return { width: String(k.width), keyword: k.keyword, alph: k.alph }; },
      info(k) { return `width=${k.width} key=${k.keyword} alph=${k.alph || 'AZ'}`; },
      enc(t, k) {
        const alph = alphOf(k.alph), m = indexMap(alph), n = t.length, o = new Array(n), kw = k.keyword;
        vpairs(n, k.width, (i, j, col) => {
          const kk = m[code(kw, col % kw.length)], p1 = m[code(t, i)], p2 = m[code(t, j)];
          if ((p2 - p1 + 26) % 26 === kk) { o[i] = alph[(p1 + 1) % 26]; o[j] = alph[(p2 + 1) % 26]; } else { o[i] = alph[(p2 - kk + 26) % 26]; o[j] = alph[(p1 + kk) % 26]; }
        }, (i, col) => { o[i] = alph[(m[code(t, i)] + m[code(kw, col % kw.length)]) % 26]; });
        return o.join('');
      },
      dec(t, k) {
        const alph = alphOf(k.alph), m = indexMap(alph), n = t.length, o = new Array(n), kw = k.keyword;
        vpairs(n, k.width, (i, j, col) => {
          const kk = m[code(kw, col % kw.length)], c1 = m[code(t, i)], c2 = m[code(t, j)];
          if ((c2 - c1 + 26) % 26 === kk) { o[i] = alph[(c1 + 25) % 26]; o[j] = alph[(c2 + 25) % 26]; } else { o[i] = alph[(c2 - kk + 26) % 26]; o[j] = alph[(c1 + kk) % 26]; }
        }, (i, col) => { o[i] = alph[(m[code(t, i)] - m[code(kw, col % kw.length)] + 26) % 26]; });
        return o.join('');
      },
    };
  }

  // The Slidefair rule on one pair (alphabet indices) and its inverse.
  function slidePair(p1, p2, kk) { return (p2 - p1 + 26) % 26 === kk ? [(p1 + 1) % 26, (p2 + 1) % 26] : [(p2 - kk + 26) % 26, (p1 + kk) % 26]; }
  function unslidePair(c1, c2, kk) { return (c2 - c1 + 26) % 26 === kk ? [(c1 + 25) % 26, (c2 + 25) % 26] : [(c2 - kk + 26) % 26, (c1 + kk) % 26]; }

  // Slidefair on letters `gap` rows apart: the rows are taken in blocks of 2*gap and each
  // row of a block's first half is paired with the row `gap` below it (gap 3 in rows of 7
  // pairs letters 21 apart). One key letter per column; unpaired letters take it as a shift.
  function vpairsGap(n, w, gap, each, single) {
    for (let i = 0; i < n; i++) {
      const row = Math.floor(i / w);
      if (row % (2 * gap) < gap) { const j = i + gap * w; if (j < n) each(i, j, i % w); else single(i, i % w); }
    }
  }
  function vslidegap(cfg) {
    cfg = cfg || {};
    const run = (t, k, f, single) => {
      const alph = alphOf(k.alph), m = indexMap(alph), n = t.length, o = new Array(n), kw = k.keyword;
      vpairsGap(n, k.width, k.gap, (i, j, col) => {
        const r = f(m[code(t, i)], m[code(t, j)], m[code(kw, col % kw.length)]);
        o[i] = alph[r[0]]; o[j] = alph[r[1]];
      }, (i, col) => { o[i] = alph[single(m[code(t, i)], m[code(kw, col % kw.length)])]; });
      return o.join('');
    };
    return {
      kind: 'vslidegap', title: cfg.title || 'Slidefair on letters rows apart',
      fields: [{ name: 'width', label: 'Grid width', type: 'number', min: 1, max: 400 },
        { name: 'gap', label: 'Rows between the two letters of a pair (2 or more)', type: 'number', min: 2, max: 20 },
        { name: 'keyword', label: 'Keyword (one letter per column, repeating)', type: 'text', placeholder: 'e.g. KRYPTOS' }, ALPH_FIELD],
      random(o) {
        const width = cfg.width === 'shared' ? o.width : (o.theme ? 7 : randInt(4, 12));
        return { width, gap: o.theme ? randChoice([3, 3, 2]) : randChoice([2, 3]), keyword: o.theme ? randChoice(THEME_WORDS_7) : pickDictionaryWord(4, 10), alph: randomAlphKeyword(o) };
      },
      parse(v) { return { width: parseIntIn(v.width, 'Grid width', 1, 400), gap: parseIntIn(v.gap, 'Gap', 2, 20), keyword: parseWord(v.keyword, 'Keyword'), alph: onlyLetters(v.alph) }; },
      toValues(k) { return { width: String(k.width), gap: String(k.gap), keyword: k.keyword, alph: k.alph }; },
      info(k) { return `width=${k.width} gap=${k.gap} key=${k.keyword} alph=${k.alph || 'AZ'}`; },
      enc(t, k) { return run(t, k, slidePair, (p, kk) => (p + kk) % 26); },
      dec(t, k) { return run(t, k, unslidePair, (c, kk) => (c - kk + 26) % 26); },
    };
  }

  // Slidefair on neighbouring letters (the classical digraphic use): letters 1-2, 3-4, ...
  // are pairs, the n-th pair takes the n-th keyword letter; an odd last letter is shifted.
  function hslide(cfg) {
    cfg = cfg || {};
    const run = (t, k, f, single) => {
      const alph = alphOf(k.alph), m = indexMap(alph), n = t.length, o = new Array(n), kw = k.keyword;
      for (let i = 0; i < n; i += 2) {
        const kk = m[code(kw, (i >> 1) % kw.length)];
        if (i + 1 < n) { const r = f(m[code(t, i)], m[code(t, i + 1)], kk); o[i] = alph[r[0]]; o[i + 1] = alph[r[1]]; } else o[i] = alph[single(m[code(t, i)], kk)];
      }
      return o.join('');
    };
    return {
      kind: 'hslide', title: cfg.title || 'Slidefair on neighbouring letters',
      fields: [{ name: 'keyword', label: 'Keyword (one letter per pair, repeating)', type: 'text', placeholder: 'e.g. KRYPTOS' }, ALPH_FIELD],
      random(o) { return { keyword: o.theme ? randChoice(THEME_WORDS) : pickDictionaryWord(4, 10), alph: randomAlphKeyword(o) }; },
      parse(v) { return { keyword: parseWord(v.keyword, 'Keyword'), alph: onlyLetters(v.alph) }; },
      toValues(k) { return { keyword: k.keyword, alph: k.alph }; },
      info(k) { return `key=${k.keyword} alph=${k.alph || 'AZ'}`; },
      enc(t, k) { return run(t, k, slidePair, (p, kk) => (p + kk) % 26); },
      dec(t, k) { return run(t, k, unslidePair, (c, kk) => (c - kk + 26) % 26); },
    };
  }

  // --- a repeating key shifted by a second keyword, one letter per grid row ---------------
  // key(row r, column c) = colkey[c] + rowkey[r] on the alphabet's indices: within a row it is
  // the column keyword, and every row moves it by the next letter of the row keyword (the
  // "key stepped each row" with the step taken from a word instead of a fixed number).
  function rowkey(cfg) {
    cfg = cfg || {};
    const keyAt = (k) => { const kw = k.keyword, rk = k.rowKeyword, w = kw.length; return (i, p, c, m) => (m[code(kw, i % w)] + m[code(rk, Math.floor(i / w) % rk.length)]) % 26; };
    return {
      kind: 'rowkey', title: cfg.title || 'repeating key shifted by a row keyword',
      fields: [{ name: 'keyword', label: 'Column keyword (its length is the grid width)', type: 'text', placeholder: 'e.g. KRYPTOS' },
        { name: 'rowKeyword', label: 'Row keyword (one letter per grid row, repeating)', type: 'text', placeholder: 'e.g. BERLIN' }, ALPH_FIELD, MODE_FIELD],
      random(o) {
        let rk = o.theme ? randChoice(THEME_WORDS) : pickDictionaryWord(4, 9);
        if (rk.length < 2) rk += 'B';
        return { keyword: wordOfLength(o.width, o.theme), rowKeyword: rk, alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) };
      },
      parse(v) { return { keyword: parseWord(v.keyword, 'Column keyword'), rowKeyword: parseWord(v.rowKeyword, 'Row keyword'), alph: onlyLetters(v.alph), mode: parseMode(v.mode) }; },
      toValues(k) { return { keyword: k.keyword, rowKeyword: k.rowKeyword, alph: k.alph, mode: k.mode }; },
      info(k) { return `key=${k.keyword} rows=${k.rowKeyword} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, keyAt(k)); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, keyAt(k)); },
    };
  }

  // --- move-to-front / move-to-back with one alphabet per grid column ---------------------
  // Every column of the grid keeps its own copy of the keyed alphabet. A letter becomes its
  // current position in its column's alphabet (A = 0) and then moves to the front (or the
  // back) of that alphabet only, so a letter that recurs down a column gives the same output
  // letter (A for front, Z for back) one row apart.
  function colmt(cfg) {
    cfg = cfg || {};
    const front = cfg.end !== 'back';
    const move = (a, idx, ch) => { a.splice(idx, 1); if (front) a.unshift(ch); else a.push(ch); };
    return {
      kind: front ? 'colmtf' : 'colmtb', title: cfg.title || `move-to-${front ? 'front' : 'back'}, one alphabet per column`,
      fields: [{ name: 'width', label: 'Grid width (one self-rearranging alphabet per column)', type: 'number', min: 1, max: 400 },
        { name: 'keyword', label: 'Keyword (builds every column\'s starting mixed alphabet)', type: 'text', placeholder: 'e.g. SHADOW' }],
      random(o) {
        const width = cfg.width === 'shared' ? o.width : (o.theme ? 7 : randInt(4, 12));
        return { width, keyword: o.theme ? randChoice(THEME_WORDS) : pickDictionaryWord(5, 9) };
      },
      parse(v) { return { width: parseIntIn(v.width, 'Grid width', 1, 400), keyword: parseWord(v.keyword, 'Keyword') }; },
      toValues(k) { return { width: String(k.width), keyword: k.keyword }; },
      info(k) { return `width=${k.width} keyword=${k.keyword}`; },
      enc(t, k) {
        const s = keyedAlphabet26(k.keyword), lists = [];
        for (let c = 0; c < k.width; c++) lists.push(s.split(''));
        let o = '';
        for (let i = 0; i < t.length; i++) { const a = lists[i % k.width], idx = a.indexOf(t[i]); o += ALPHABET[idx]; move(a, idx, t[i]); }
        return o;
      },
      dec(t, k) {
        const s = keyedAlphabet26(k.keyword), lists = [];
        for (let c = 0; c < k.width; c++) lists.push(s.split(''));
        let o = '';
        for (let i = 0; i < t.length; i++) { const a = lists[i % k.width], idx = code(t, i), ch = a[idx]; o += ch; move(a, idx, ch); }
        return o;
      },
    };
  }

  // --- written down the columns in keyword order ---------------------------------------
  // The keyword columnar transposition run backwards: the text fills the columns of the grid
  // (taken in the keyword's alphabetical order, each top to bottom) and is read off in rows.
  function colwrite(cfg) {
    cfg = cfg || {};
    const order = (k) => orderFromRanks(keywordColumnRanks(k.keyword));
    return {
      kind: 'colwrite', title: cfg.title || 'written down keyword-ordered columns',
      fields: [{ name: 'keyword', label: 'Column keyword (its length is the grid width; the columns are filled in its alphabetical order)', type: 'text', placeholder: 'e.g. KRYPTOS' }],
      random(o) {
        if (o.theme && o.width === 7) return { keyword: randChoice(THEME_WORDS_7) };
        return { keyword: pickDistinctLetterWord(o.width, o.width) || wordOfLength(o.width, false) };
      },
      parse(v) { const k = parseWord(v.keyword, 'Column keyword'); if (k.length < 2) throw new Error('Column keyword needs at least 2 letters.'); return { keyword: k }; },
      toValues(k) { return { keyword: k.keyword }; },
      info(k) { return `columns=${k.keyword}`; },
      enc(t, k) { return columnarDecryptRaw(t, order(k)); },
      dec(t, k) { return columnarEncryptRaw(t, order(k)); },
    };
  }

  // --- grid autokey from the two letters above ("Fibonacci" feedback) -----------------------
  // key(i) = src[i - w] + src[i - 2w] (src = plaintext or ciphertext); the first row is keyed
  // by the primer, the second by the primer plus the letter above.
  function autokey2(cfg) {
    cfg = cfg || {};
    const fb = cfg.feedback || 'pt';
    const keyAt = (k) => {
      const pr = k.primer, w = pr.length;
      return (i, p, c, m) => {
        const src = fb === 'ct' ? c : p;
        if (i < w) return m[code(pr, i)];
        if (i < 2 * w) return (src[i - w] + m[code(pr, i - w)]) % 26;
        return (src[i - w] + src[i - 2 * w]) % 26;
      };
    };
    return {
      kind: `autokey2-${fb}`, title: cfg.title || `${fb === 'ct' ? 'ciphertext' : 'plaintext'} autokey from the two letters above`,
      fields: [{ name: 'primer', label: `Primer (its length is the grid width; ${fb === 'ct' ? 'ciphertext' : 'plaintext'} feedback from two rows)`, type: 'text', placeholder: 'e.g. KRYPTOS' }, ALPH_FIELD, MODE_FIELD],
      random(o) { return { primer: wordOfLength(o.width, o.theme), alph: randomAlphKeyword(o), mode: randomMode(cfg.modes) }; },
      parse(v) { return { primer: parseWord(v.primer, 'Primer'), alph: onlyLetters(v.alph), mode: parseMode(v.mode) }; },
      toValues(k) { return { primer: k.primer, alph: k.alph, mode: k.mode }; },
      info(k) { return `primer=${k.primer} alph=${k.alph || 'AZ'} ${k.mode}`; },
      enc(t, k) { return tableauEnc(t, k.alph, k.mode, keyAt(k)); },
      dec(t, k) { return tableauDec(t, k.alph, k.mode, keyAt(k)); },
    };
  }

  // --- two systems on alternate letters -------------------------------------------
  function interleave(a, b, cfg) {
    cfg = cfg || {};
    const pre = (fields, tag, name) => fields.map((f) => Object.assign({}, f, { name: `${tag}_${f.name}`, label: `${name}: ${f.label}` }));
    const sub = (v, tag) => { const o = {}; Object.keys(v).forEach((kk) => { if (kk.startsWith(tag + '_')) o[kk.slice(tag.length + 1)] = v[kk]; }); return o; };
    const tagv = (v, tag) => { const o = {}; Object.keys(v).forEach((kk) => { o[`${tag}_${kk}`] = v[kk]; }); return o; };
    const split = (t) => { let x = '', y = ''; for (let i = 0; i < t.length; i++) { if (i % 2 === 0) x += t[i]; else y += t[i]; } return [x, y]; };
    const merge = (x, y) => { let o = ''; for (let i = 0; i < x.length + y.length; i++) o += i % 2 === 0 ? x[i >> 1] : y[i >> 1]; return o; };
    return {
      kind: 'interleave', title: cfg.title || 'two systems on alternate letters',
      fields: pre(a.fields, 'a', 'odd letters').concat(pre(b.fields, 'b', 'even letters')),
      random(o) { const half = Object.assign({}, o, { ptLength: Math.ceil((o.ptLength || 97) / 2) }); return { a: a.random(half), b: b.random(half) }; },
      parse(v) { return { a: a.parse(sub(v, 'a')), b: b.parse(sub(v, 'b')) }; },
      toValues(k) { return Object.assign(tagv(a.toValues(k.a), 'a'), tagv(b.toValues(k.b), 'b')); },
      info(k) { return `odd[${a.info(k.a)}] even[${b.info(k.b)}]`; },
      enc(t, k) { const [x, y] = split(t); return merge(a.enc(x, k.a), b.enc(y, k.b)); },
      dec(t, k) { const [x, y] = split(t); return merge(a.dec(x, k.a), b.dec(y, k.b)); },
    };
  }

  // --- an existing cipher of this generator as a step ---------------------------------
  function existing(id, title) {
    const def = () => CIPHERS[id];
    return {
      kind: id, title: title || id,
      get fields() { return def().fields; },
      random(o) { const rk = def().randomKey({ ptLength: o.ptLength || 97 }); return { key: rk.key, values: rk.values }; },
      parse(v) { return { key: def().keyFromValues(v), values: Object.assign({}, v) }; },
      toValues(k) { return k.values; },
      info(k) { return def().keyInfo(k.key); },
      enc(t, k) { return def().encrypt(t, k.key); },
      dec(t, k) { return def().decrypt(t, k.key); },
    };
  }

  // =====================================================================
  // Pipelines
  // =====================================================================
  function makeScheme(def) {
    const layers = def.layers;
    const fname = (j, f) => `s${j + 1}_${f}`;
    const fields = [];
    layers.forEach((ly, j) => ly.fields.forEach((f) => fields.push(Object.assign({}, f, { name: fname(j, f.name), label: `Step ${j + 1} (${ly.title}): ${f.label}` }))));
    const toValues = (key) => { const v = {}; layers.forEach((ly, j) => { const lv = ly.toValues(key.steps[j]); Object.keys(lv).forEach((f) => { v[fname(j, f)] = lv[f]; }); }); return v; };
    return {
      id: def.id, label: def.label, group: 'k4like', family: def.family, hint: def.hint, motive: def.motive, layers,
      wave: def.wave || 1, parent: def.parent || null,
      // true when every ciphertext letter stands where its plaintext letter stood (no transposition step)
      positional: layers.every((ly) => ['route', 'columnar', 'skip'].indexOf(ly.kind) < 0),
      fields,
      randomKey(opts) {
        const o = Object.assign({ ptLength: 97 }, opts || {});
        if (o.width == null) o.width = o.theme ? 7 : randInt(5, 9);
        const key = { steps: layers.map((ly) => ly.random(o)) };
        return { key, values: toValues(key) };
      },
      keyFromValues(values) {
        return { steps: layers.map((ly, j) => { const v = {}; ly.fields.forEach((f) => { v[f.name] = values[fname(j, f.name)]; }); return ly.parse(v); }) };
      },
      keyInfo(key) { return layers.map((ly, j) => `${j + 1}:${ly.kind}[${ly.info(key.steps[j])}]`).join(' > '); },
      encrypt(pt, key) { let t = pt; for (let j = 0; j < layers.length; j++) t = layers[j].enc(t, key.steps[j]); return t; },
      decrypt(ct, key) { let t = ct; for (let j = layers.length - 1; j >= 0; j--) t = layers[j].dec(t, key.steps[j]); return t; },
    };
  }

  const W = { len: 'width' };   // "as long as the grid is wide"
  const SCHEMES = [];
  const add = (def) => SCHEMES.push(makeScheme(def));

  // ---- A. feedback on a grid (the letter above as key) ------------------------------
  add({ id: 'k4l_ct_autokey', family: 'grid feedback', label: 'K4-like: Grid Autokey (Ciphertext Above)',
    layers: [autokey({ feedback: 'ct' })],
    motive: 'Write the message in rows as wide as the keyword (7 for KRYPTOS) and key each letter with the ciphertext letter above it. A ciphertext letter repeats the one above whenever the plaintext letter is the first letter of the alphabet in use, so repeats at lag 7 follow that letter\'s frequency.',
    hint: 'The message is written in rows as wide as the primer; the primer keys the first row and every later letter is keyed by the ciphertext letter directly above it. Ciphertext repeats at a lag of the grid width are as common as the first letter of the alphabet is in the plaintext.' });
  add({ id: 'k4l_ct_autokey_vig', family: 'grid feedback', label: 'K4-like: Grid Autokey Then Repeating Key',
    layers: [autokey({ feedback: 'ct' }), periodic(W)],
    motive: 'The same, then masked with a repeating key of the same width. The mask is constant down each column, so the lag-7 repeats survive it while the direct autokey relation does not.',
    hint: 'Grid autokey (each letter keyed by the ciphertext letter above), then a repeating key as long as the grid is wide. The second step leaves the repeats at that lag in place.' });
  add({ id: 'k4l_vig_ct_autokey', family: 'grid feedback', label: 'K4-like: Repeating Key Then Grid Autokey',
    layers: [periodic(W), autokey({ feedback: 'ct' })],
    motive: 'A K1/K2-style repeating key first, then the grid autokey as the second layer.',
    hint: 'A repeating key as long as the grid is wide, then grid autokey on the result (each letter keyed by the ciphertext letter above).' });
  add({ id: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Plaintext Grid Autokey Then Repeating Key',
    layers: [autokey({ feedback: 'pt' }), periodic(W)],
    motive: 'Each letter keyed by the plaintext letter above it, then a repeating key of the same width.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, then a repeating key as long as the grid is wide is applied.' });
  add({ id: 'k4l_grid_autokey_2d', family: 'grid feedback', label: 'K4-like: Two-Way Grid Autokey',
    layers: [autokey({ feedback: 'ct', left: true })],
    motive: 'Feedback in two directions on the grid: every column is keyed by the ciphertext letter above, except one column keyed by the ciphertext letter to its left. That column doubles the letter before it whenever its plaintext letter is the first letter of the alphabet, so doubled letters pile up in one column while lag-7 repeats come from the rest.',
    hint: 'Grid autokey in which one chosen column is keyed by the ciphertext letter to its left instead of the one above. Doubled letters then start in the column before it, and repeats at the grid width come from the other columns.' });
  add({ id: 'k4l_grid_autokey_2d_vig', family: 'grid feedback', label: 'K4-like: Two-Way Grid Autokey Then Repeating Key',
    layers: [autokey({ feedback: 'ct', left: true }), periodic(W)],
    motive: 'The two-way grid autokey under a repeating-key mask of the same width.',
    hint: 'Two-way grid autokey, then a repeating key as long as the grid is wide.' });
  add({ id: 'k4l_chain_route', family: 'grid feedback', label: 'K4-like: Chained Letters Written Down Columns',
    layers: [autokey({ feedback: 'ct', lag: 1 }), route({ fixed: { route: 'cols_down', inverse: true } })],
    motive: 'A chain in which each letter is keyed by the ciphertext letter before it produces many doubled letters; writing that chain down the columns of a 7-wide grid and reading the rows turns the doubles into repeats at lag 7.',
    hint: 'Each letter is keyed by the ciphertext letter before it (primer of one letter), and the result is written down the columns of a grid and read off in rows.' });
  add({ id: 'k4l_chain_route_vig', family: 'grid feedback', label: 'K4-like: Chained Letters Down Columns Then Repeating Key',
    layers: [autokey({ feedback: 'ct', lag: 1 }), route({ fixed: { route: 'cols_down', inverse: true } }), periodic(W)],
    motive: 'The same with a repeating key of the grid width on top.',
    hint: 'Chained letters written down the columns of a grid and read in rows, then a repeating key as long as the grid is wide.' });
  add({ id: 'k4l_ct_autokey_running', family: 'grid feedback', label: 'K4-like: Grid Autokey Then Running-Key Mask',
    layers: [autokey({ feedback: 'ct' }), running()],
    motive: 'Grid autokey masked by a long key text. The mask changes from letter to letter, so it should erase the lag-7 repeats; included to measure that.',
    hint: 'Grid autokey, then a running key (a long text) added letter by letter.' });

  // ---- B. palimpsest: a classical step under a long mask ----------------------------
  add({ id: 'k4l_q3_running', family: 'palimpsest mask', label: 'K4-like: Quagmire III Then Running-Key Mask',
    layers: [periodic({ keyed: true }), running()],
    motive: 'The K1/K2 method (keyed alphabet, short keyword) with a second layer written over it: a long key taken from text, on the sculpture the K1-K3 solutions or panels. "Layer two" and PALIMPSEST read literally.',
    hint: 'A keyed-alphabet repeating-key cipher (as Kryptos K1 and K2), then a running key (a long text) added letter by letter.' });
  add({ id: 'k4l_double_running', family: 'palimpsest mask', label: 'K4-like: Two Running-Key Masks',
    layers: [running(), running()],
    motive: 'Two long texts written over the message. If both are ordinary language, the message is recoverable only by someone who knows one of them, and each of the three texts can be read as the "message".',
    hint: 'Two running keys (two long texts) applied one after the other.' });
  add({ id: 'k4l_columnar_q3_running', family: 'palimpsest mask', label: 'K4-like: Columnar, Quagmire III, Running-Key Mask',
    layers: [columnar(), periodic({ keyed: true }), running()],
    motive: 'Three layers: a 7-column transposition, the K1/K2 method, then a long mask.',
    hint: 'A keyword columnar transposition, then a keyed-alphabet repeating key, then a running key.' });
  add({ id: 'k4l_q3_tableau', family: 'palimpsest mask', label: 'K4-like: Quagmire III Then Tableau Overlay',
    layers: [periodic({ keyed: true }), tableau()],
    motive: 'The mask is the engraved tableau itself: the message grid is laid on the tableau and each letter is shifted by the tableau letter under it, a key that advances one step per column and per row.',
    hint: 'A keyed-alphabet repeating key, then a progressive key that advances by fixed steps along each row and from row to row (a message grid laid over a tableau).' });
  add({ id: 'k4l_tableau_overlay', family: 'palimpsest mask', label: 'K4-like: Tableau Overlay',
    layers: [tableau()],
    motive: 'The tableau overlay alone.',
    hint: 'A progressive key that advances by a fixed step along each row of a grid and by another from row to row.' });
  add({ id: 'k4l_vig_row_step', family: 'palimpsest mask', label: 'K4-like: Repeating Key Stepped Each Row',
    layers: [periodic(W), tableau({ rows: true })],
    motive: 'A 7-letter keyword whose alphabet is advanced by a fixed step after every row of 7: the key is periodic within a row but never repeats down a column.',
    hint: 'A repeating key as long as the grid is wide, whose shift advances by a fixed step after every row.' });
  add({ id: 'k4l_berlin_clock', family: 'palimpsest mask', label: 'K4-like: Berlin Clock Keystream',
    layers: [clock()],
    motive: 'The key is a ticking Berlin clock: for each letter, the number of lamps lit on the Mengenlehreuhr as the time advances.',
    hint: 'The key for each letter is the number of lamps lit on the Berlin set-theory clock (5-hour, 1-hour, 5-minute and 1-minute rows) as the time advances by a fixed number of minutes per letter.' });
  add({ id: 'k4l_q3_berlin_clock', family: 'palimpsest mask', label: 'K4-like: Quagmire III Then Berlin Clock',
    layers: [periodic({ keyed: true }), clock()],
    motive: 'The K1/K2 method, then the ticking-clock key as the second layer.',
    hint: 'A keyed-alphabet repeating key, then the Berlin clock keystream.' });

  // ---- C. fractionation ("change the language base") --------------------------------
  add({ id: 'k4l_frac', family: 'fractionation', label: 'K4-like: 2x13 Fractionation',
    layers: [frac()],
    motive: 'Scheidt: "change the language base". Each letter becomes a half-bit and a 1-of-13 part on a 2x13 grid of the keyed alphabet; the bits slide along the row and the parts are recombined. Length and alphabet are unchanged.',
    hint: 'The keyed alphabet sits in a 2x13 (or 13x2) grid. Each letter keeps its 1-of-13 part and takes the half-bit of a letter a fixed number of places along its row, so it becomes either itself or its partner in the grid.' });
  add({ id: 'k4l_frac_vig', family: 'fractionation', label: 'K4-like: 2x13 Fractionation Then Repeating Key',
    layers: [frac({ width: 'shared' }), periodic(W)],
    motive: 'The fractionation in rows of 7, masked by a 7-letter repeating key.',
    hint: '2x13 fractionation along rows of the grid, then a repeating key as long as the grid is wide.' });
  add({ id: 'k4l_vig_frac', family: 'fractionation', label: 'K4-like: Repeating Key Then 2x13 Fractionation',
    layers: [periodic(W), frac({ width: 'shared' })],
    motive: 'The repeating key first, the fractionation second.',
    hint: 'A repeating key as long as the grid is wide, then 2x13 fractionation along the rows.' });
  add({ id: 'k4l_frac_running', family: 'fractionation', label: 'K4-like: 2x13 Fractionation Then Running-Key Mask',
    layers: [frac(), running()],
    motive: 'The language-base change as the "mask", then a long key.',
    hint: '2x13 fractionation, then a running key.' });
  add({ id: 'k4l_frac_ct_autokey', family: 'fractionation', label: 'K4-like: 2x13 Fractionation Then Grid Autokey',
    layers: [frac({ width: 'shared' }), autokey({ feedback: 'ct' })],
    motive: 'Fractionation along rows of 7, then each letter keyed by the ciphertext letter above.',
    hint: '2x13 fractionation along the rows, then grid autokey.' });

  // ---- D. vertical digraphs ----------------------------------------------------------
  add({ id: 'k4l_vhill', family: 'vertical digraphs', label: 'K4-like: Hill on Vertical Pairs',
    layers: [vhill()],
    motive: 'HILL is spelled down the edge of the tableau. A 2x2 Hill cipher on pairs of letters one above the other (rows of 7 or 21) makes a vertical pair of ciphertext letters repeat whenever the plaintext pair does, which is what repeated vertical bigrams are.',
    hint: 'The message is written in rows; rows are taken in twos and a 2x2 Hill matrix is applied to each letter and the letter below it. Unpaired letters get a fixed shift.' });
  add({ id: 'k4l_vhill_vig', family: 'vertical digraphs', label: 'K4-like: Hill on Vertical Pairs Then Repeating Key',
    layers: [vhill({ width: 'shared' }), periodic(W)],
    motive: 'Vertical Hill pairs in rows of 7 under a 7-letter repeating key.',
    hint: 'Hill on vertical pairs, then a repeating key as long as the grid is wide.' });
  add({ id: 'k4l_vhill_running', family: 'vertical digraphs', label: 'K4-like: Hill on Vertical Pairs Then Running-Key Mask',
    layers: [vhill(), running()],
    motive: 'Vertical Hill pairs under a long mask.',
    hint: 'Hill on vertical pairs, then a running key.' });
  add({ id: 'k4l_vslide', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs',
    layers: [vslide()],
    motive: 'Slidefair is the digraphic use of a Vigenere tableau. Applied to vertical pairs with one key letter per column, it uses the engraved tableau two letters at a time.',
    hint: 'The message is written in rows; rows are taken in twos and each letter and the letter below it are enciphered together by Slidefair, with one key letter per column.' });
  add({ id: 'k4l_vslide_running', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs Then Running-Key Mask',
    layers: [vslide(), running()],
    motive: 'Vertical Slidefair under a long mask.',
    hint: 'Slidefair on vertical pairs, then a running key.' });
  add({ id: 'k4l_vslide_ct_autokey', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs Then Grid Autokey',
    layers: [vslide({ width: 'shared' }), autokey({ feedback: 'ct' })],
    motive: 'Vertical Slidefair in rows of 7, then each letter keyed by the ciphertext letter above.',
    hint: 'Slidefair on vertical pairs, then grid autokey of the same width.' });

  // ---- E. K3-style routes with a substitution ------------------------------------------
  add({ id: 'k4l_route_q3', family: 'route + substitution', label: 'K4-like: Grid Route Then Quagmire III',
    layers: [route(), periodic({ keyed: true })],
    motive: '"Two systems": the K3 method (a grid route) followed by the K1/K2 method.',
    hint: 'A grid route transposition (rotation, snake, spiral ...), then a keyed-alphabet repeating key.' });
  add({ id: 'k4l_q3_route', family: 'route + substitution', label: 'K4-like: Quagmire III Then Grid Route',
    layers: [periodic({ keyed: true }), route()],
    motive: 'The K1/K2 method followed by the K3 method.',
    hint: 'A keyed-alphabet repeating key, then a grid route transposition.' });
  add({ id: 'k4l_route_ct_autokey', family: 'route + substitution', label: 'K4-like: Grid Route Then Grid Autokey',
    layers: [route(), autokey({ feedback: 'ct' })],
    motive: 'A grid route, then each letter keyed by the ciphertext letter above.',
    hint: 'A grid route transposition, then grid autokey.' });
  add({ id: 'k4l_skip_vig', family: 'route + substitution', label: 'K4-like: Decimation Then Repeating Key',
    layers: [skip(), periodic()],
    motive: 'Every 7th letter (97 is prime, so any step visits every letter), then a repeating key.',
    hint: 'Take every n-th letter, wrapping round, then apply a repeating key.' });
  add({ id: 'k4l_route_running', family: 'route + substitution', label: 'K4-like: Grid Route Then Running-Key Mask',
    layers: [route(), running()],
    motive: 'The K3 method under a long mask.',
    hint: 'A grid route transposition, then a running key.' });

  // ---- F. two systems on alternate letters ----------------------------------------------
  add({ id: 'k4l_dual_vig_beaufort', family: 'two systems', label: 'K4-like: Two Systems on Alternate Letters',
    layers: [interleave(periodic({ modes: ['vig'] }), periodic({ modes: ['beau'] }))],
    motive: 'Sanborn: "two systems of enciphering the bottom text". Odd letters by one keyword and rule, even letters by another.',
    hint: 'Odd-numbered letters are enciphered with one repeating key (Vigenere rule), even-numbered letters with another (Beaufort rule).' });
  add({ id: 'k4l_dual_q3_autokey', family: 'two systems', label: 'K4-like: Repeating Key and Autokey on Alternate Letters',
    layers: [interleave(periodic(), autokey({ feedback: 'ct' }))],
    motive: 'Two unlike systems interleaved: a repeating key on the odd letters, a grid autokey on the even letters.',
    hint: 'Odd-numbered letters are enciphered with a repeating key; even-numbered letters, taken on their own, with a grid autokey.' });

  // ---- G. a self-modifying alphabet under a repeating key ----------------------------------
  add({ id: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Front Then Repeating Key',
    layers: [existing('move_to_front', 'Move-to-Front substitution'), periodic(W)],
    motive: 'Move-to-front turns a repeated plaintext letter into an A, so it yields many identical letters; a repeating key then spreads them over the alphabet by column.',
    hint: 'Move-to-Front substitution, then a repeating key as long as the grid is wide.' });

  // --- keys that hide their own period -----------------------------------------------
  add({ id: 'k4l_interrupted_key', family: 'self-masking key', label: 'K4-like: Interrupted Repeating Key',
    layers: [interrupted({ len: 'width' })],
    motive: 'A short keyword that goes back to its first letter after every occurrence of a chosen letter. Military courses of the period taught it as the way to mask the period of a repeating key, and it is simple, remembered and keyword-driven.',
    hint: 'A repeating key that restarts from its first letter after every occurrence of a chosen letter in the plaintext or in the ciphertext.' });
  add({ id: 'k4l_interrupted_key_ct_autokey', family: 'self-masking key', label: 'K4-like: Interrupted Key Then Grid Autokey',
    layers: [interrupted({ len: 'width' }), autokey({ feedback: 'ct' })],
    motive: 'The interrupted key as the first system, the grid autokey as the second.',
    hint: 'An interrupted repeating key, then grid autokey (each letter keyed by the ciphertext letter above).' });
  add({ id: 'k4l_chain_addition', family: 'self-masking key', label: 'K4-like: Chain-Addition Key',
    layers: [chainadd({ len: 'width' })],
    motive: 'A key grown from a 7-letter primer by adding its own earlier terms (the Gromark idea). It can be remembered as one word and worked by hand, and its output looks like a one-time pad.',
    hint: 'The key begins with a primer word and continues by chain addition: each new term is the sum of two neighbouring terms one primer-length back, in base 10 or 26.' });
  add({ id: 'k4l_q3_chain_addition', family: 'self-masking key', label: 'K4-like: Quagmire III Then Chain-Addition Key',
    layers: [periodic({ keyed: true }), chainadd({ len: 'width' })],
    motive: 'The K1/K2 method with a chain-addition key as the masking layer.',
    hint: 'A keyed-alphabet repeating key, then a chain-addition key grown from a primer word.' });

  // --- found by the automated search over layer combinations (scripts/search.js) ----------
  add({ id: 'k4l_vig_columns_read', family: 'substitution + columns', label: 'K4-like: Repeating Key Then Read Down Columns',
    layers: [periodic(W), route({ fixed: { route: 'cols_down', inverse: false } })],
    motive: 'The top result of the automated search, and "two systems" in the plainest sense: the K1/K2 method with a key as long as the grid is wide, then the grid read off by columns. Each column is one alphabet, so reading down the columns strings together letters of one alphabet: doubled letters, repeats at short lags and repeated pairs all rise while the overall letter counts stay flat. It moves letters, so it does not keep a crib in place.',
    hint: 'A repeating key as long as the grid is wide, then the grid (filled in rows) is read off down its columns.' });
  add({ id: 'k4l_vig_columns_write', family: 'substitution + columns', label: 'K4-like: Repeating Key Then Written Down Columns',
    layers: [periodic(W), route({ fixed: { route: 'cols_down', inverse: true } })],
    motive: 'The same pair of systems with the grid filled the other way: the keyed text is written down the columns and read in rows, which puts letters of one alphabet side by side along each row.',
    hint: 'A repeating key as long as the grid is wide, then the result is written down the columns of the grid and read off in rows.' });
  add({ id: 'k4l_vig_columnar', family: 'substitution + columns', label: 'K4-like: Repeating Key Then Columnar Transposition',
    layers: [periodic(W), columnar({ len: 'width' })],
    motive: 'The same with the columns taken in keyword order: a repeating key and a columnar transposition of the same width.',
    hint: 'A repeating key, then a keyword columnar transposition with as many columns as the key has letters.' });
  add({ id: 'k4l_columns_row_step', family: 'substitution + columns', label: 'K4-like: Written Down Columns Then Key Stepped Each Row',
    layers: [route({ fixed: { route: 'cols_down', inverse: true } }), tableau({ rows: true })],
    motive: 'A search result: the message is written down the columns and read in rows, then enciphered with a keyword whose alphabet advances after every row.',
    hint: 'The message is written down the columns of a grid and read in rows, then a repeating key as long as the grid is wide is applied, advancing by a fixed step after every row.' });
  add({ id: 'k4l_vslide_columns', family: 'substitution + columns', label: 'K4-like: Slidefair on Vertical Pairs Then Written Down Columns',
    layers: [vslide({ width: 'shared' }), route({ fixed: { route: 'cols_down', inverse: true } })],
    motive: 'A search result: the tableau used two letters at a time on vertical pairs, then the grid re-written by columns.',
    hint: 'Slidefair on vertical pairs of the grid, then the result is written down the columns and read in rows.' });
  add({ id: 'k4l_columns_vhill', family: 'substitution + columns', label: 'K4-like: Written Down Columns Then Hill on Vertical Pairs',
    layers: [route({ fixed: { route: 'cols_down', inverse: true } }), vhill({ width: 'shared' })],
    motive: 'A search result with the most repeated vertical pairs at width 7: a column rewrite, then a 2x2 Hill step on each letter and the one below it.',
    hint: 'The message is written down the columns of a grid and read in rows, then a 2x2 Hill matrix is applied to vertical pairs.' });
  add({ id: 'k4l_columns_pt_autokey', family: 'substitution + columns', label: 'K4-like: Written Down Columns Then Plaintext Grid Autokey',
    layers: [route({ fixed: { route: 'cols_down', inverse: true } }), autokey({ feedback: 'pt' })],
    motive: 'A search result: a column rewrite, then each letter keyed by the letter one row up in the rewritten text.',
    hint: 'The message is written down the columns of a grid and read in rows, then each letter is keyed by the (rewritten) plaintext letter one row up.' });
  add({ id: 'k4l_chain', family: 'grid feedback', label: 'K4-like: Chained Letters',
    layers: [autokey({ feedback: 'ct', lag: 1 })],
    motive: 'Each letter keyed by the ciphertext letter before it, from a one-letter primer. The plainest source of doubled letters: one appears whenever the plaintext letter is the first letter of the alphabet in use. Letters stay in place.',
    hint: 'Each letter is keyed by the ciphertext letter before it; the primer is a single letter.' });
  add({ id: 'k4l_chain_row_step', family: 'grid feedback', label: 'K4-like: Chained Letters Then Key Stepped Each Row',
    layers: [autokey({ feedback: 'ct', lag: 1 }), tableau({ rows: true })],
    motive: 'A search result that keeps letters in place: the chain, then a keyword whose alphabet advances after every row.',
    hint: 'Chained letters (each keyed by the ciphertext letter before it), then a repeating key as long as the grid is wide that advances by a fixed step after every row.' });
  add({ id: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Move-to-Back Then Key Stepped Each Row',
    layers: [existing('move_to_back', 'Move-to-Back substitution'), tableau({ rows: true })],
    motive: 'A search result that keeps letters in place: a self-rearranging alphabet, then a keyword whose alphabet advances after every row.',
    hint: 'Move-to-Back substitution, then a repeating key as long as the grid is wide that advances by a fixed step after every row.' });

  // ---- H. variations of six schemes (model-16) ----------------------------------------------
  // Each varies one of k4l_mtb_row_step, k4l_mtf_vig, k4l_chain_route_vig, k4l_chain_row_step,
  // k4l_vslide_columns and k4l_pt_autokey_vig (its `parent`) in one part: a new self-rearranging
  // alphabet, a different second key, a different column rewrite, a different pairing or feedback.
  const COLS_WRITE = { fixed: { route: 'cols_down', inverse: true } }, COLS_READ = { fixed: { route: 'cols_down', inverse: false } };
  const ROWS = { rows: true };
  const v2 = (def) => add(Object.assign({ wave: 2 }, def));

  // stateful alphabets
  v2({ id: 'k4l_mtf_row_step', parent: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Move-to-Front Then Key Stepped Each Row',
    layers: [existing('move_to_front', 'Move-to-Front substitution'), tableau(ROWS)],
    motive: 'Move-to-Back Then Key Stepped Each Row with the used letter moved to the front: a doubled plaintext letter becomes an A instead of a Z, and the row step spreads those A\'s over the alphabet row by row.',
    hint: 'Move-to-Front substitution, then every grid row is shifted by a fixed step more than the row before.' });
  v2({ id: 'k4l_mtb_vig', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Back Then Repeating Key',
    layers: [existing('move_to_back', 'Move-to-Back substitution'), periodic(W)],
    motive: 'Move-to-Front Then Repeating Key with the used letter moved to the back: a doubled plaintext letter becomes a Z, and recently used letters sit near the end of the alphabet.',
    hint: 'Move-to-Back substitution, then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_colmtf_vig', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Column Move-to-Front Then Repeating Key',
    layers: [colmt({ end: 'front', width: 'shared' }), periodic(W)],
    motive: 'Move-to-front with one alphabet per grid column: a plaintext letter that recurs in the same column one row down gives an A both times, and the repeating key keeps that pair equal, so the repeats land at the grid width.',
    hint: 'Each grid column keeps its own move-to-front alphabet (a letter becomes its position in its column\'s alphabet, then moves to that alphabet\'s front); then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_colmtb_row_step', parent: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Column Move-to-Back Then Key Stepped Each Row',
    layers: [colmt({ end: 'back', width: 'shared' }), tableau(ROWS)],
    motive: 'Move-to-back with one alphabet per grid column, then a key that steps each row: letters that recur down a column give Z\'s one row apart, which the row step turns into a constant difference down the column.',
    hint: 'Each grid column keeps its own move-to-back alphabet; then every grid row is shifted by a fixed step more than the row before.' });
  v2({ id: 'k4l_colmtf_row_step', parent: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Column Move-to-Front Then Key Stepped Each Row',
    layers: [colmt({ end: 'front', width: 'shared' }), tableau(ROWS)],
    motive: 'Move-to-front with one alphabet per grid column, then a key that steps each row.',
    hint: 'Each grid column keeps its own move-to-front alphabet; then every grid row is shifted by a fixed step more than the row before.' });
  v2({ id: 'k4l_colmtb_vig', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Column Move-to-Back Then Repeating Key',
    layers: [colmt({ end: 'back', width: 'shared' }), periodic(W)],
    motive: 'Move-to-back with one alphabet per grid column, then a repeating key of the grid width.',
    hint: 'Each grid column keeps its own move-to-back alphabet; then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_mtf_rowkey', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Front Then Row-Shifted Repeating Key',
    layers: [existing('move_to_front', 'Move-to-Front substitution'), rowkey()],
    motive: 'Move-to-front, then a repeating key that a second keyword shifts row by row: the stepped key of the row-step schemes with the steps spelled by a word.',
    hint: 'Move-to-Front substitution, then a repeating key as long as the grid is wide, shifted on every grid row by the next letter of a second (row) keyword.' });
  v2({ id: 'k4l_mtb_rowkey', parent: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Move-to-Back Then Row-Shifted Repeating Key',
    layers: [existing('move_to_back', 'Move-to-Back substitution'), rowkey()],
    motive: 'Move-to-back, then a repeating key shifted row by row by a second keyword.',
    hint: 'Move-to-Back substitution, then a repeating key as long as the grid is wide, shifted on every grid row by the next letter of a row keyword.' });
  v2({ id: 'k4l_mtf_vig_columns', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Front, Repeating Key, Written Down Columns',
    layers: [existing('move_to_front', 'Move-to-Front substitution'), periodic(W), route(COLS_WRITE)],
    motive: 'Move-to-Front Then Repeating Key, with the result written down the columns of the grid and read in rows: the A\'s of doubled letters move from neighbouring places to places a grid width apart.',
    hint: 'Move-to-Front substitution, then a repeating key as long as the grid is wide, then the result is written down the columns of the grid and read off in rows.' });

  // chained letters
  v2({ id: 'k4l_chain_rowkey', parent: 'k4l_chain_row_step', family: 'grid feedback', label: 'K4-like: Chained Letters Then Row-Shifted Repeating Key',
    layers: [autokey({ feedback: 'ct', lag: 1 }), rowkey()],
    motive: 'The chain, then a repeating key that a row keyword shifts after every row (Chained Letters Then Key Stepped Each Row with the step spelled by a word, and a keyword within the row).',
    hint: 'Chained letters (each keyed by the ciphertext letter before it), then a repeating key as long as the grid is wide, shifted on every row by the next letter of a row keyword.' });
  v2({ id: 'k4l_chain_colwrite_vig', parent: 'k4l_chain_route_vig', family: 'grid feedback', label: 'K4-like: Chained Letters Down Keyed Columns Then Repeating Key',
    layers: [autokey({ feedback: 'ct', lag: 1 }), colwrite(), periodic(W)],
    motive: 'Chained Letters Down Columns Then Repeating Key with the columns filled in keyword order: the chain\'s doubled letters still become repeats one row apart, but the columns no longer follow each other left to right.',
    hint: 'Chained letters, written down the columns of a grid taken in keyword order and read off in rows, then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_chain_route_row_step', parent: 'k4l_chain_route_vig', family: 'grid feedback', label: 'K4-like: Chained Letters Down Columns Then Key Stepped Each Row',
    layers: [autokey({ feedback: 'ct', lag: 1 }), route(COLS_WRITE), tableau(ROWS)],
    motive: 'The chain written down the columns, then a key stepped each row instead of a repeating key: the repeats one row apart get a constant difference rather than staying equal.',
    hint: 'Chained letters written down the columns of a grid and read in rows, then every row is shifted by a fixed step more than the row before.' });
  v2({ id: 'k4l_ptchain_route_vig', parent: 'k4l_chain_route_vig', family: 'grid feedback', label: 'K4-like: Plaintext-Chained Letters Down Columns Then Repeating Key',
    layers: [autokey({ feedback: 'pt', lag: 1 }), route(COLS_WRITE), periodic(W)],
    motive: 'The chain keyed by the previous plaintext letter instead of the previous ciphertext letter: two neighbouring outputs agree when the plaintext letters on either side of them agree (as in EVE, ERE), which the column rewrite turns into repeats one row apart.',
    hint: 'Each letter keyed by the plaintext letter before it, written down the columns of a grid and read in rows, then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_ptchain_row_step', parent: 'k4l_chain_row_step', family: 'grid feedback', label: 'K4-like: Plaintext-Chained Letters Then Key Stepped Each Row',
    layers: [autokey({ feedback: 'pt', lag: 1 }), tableau(ROWS)],
    motive: 'Each letter keyed by the plaintext letter before it, then a key stepped each row.',
    hint: 'Each letter keyed by the plaintext letter before it (a one-letter primer), then every grid row is shifted by a fixed step more than the row before.' });

  // Slidefair
  v2({ id: 'k4l_vslide_cols_read', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs Then Read Down Columns',
    layers: [vslide({ width: 'shared' }), route(COLS_READ)],
    motive: 'Slidefair on vertical pairs with the grid then read down its columns instead of re-written by them: each vertical pair becomes two neighbouring letters, so a repeated plaintext pair in a column gives a repeated bigram.',
    hint: 'Slidefair on vertical pairs of the grid, then the grid (filled in rows) is read off down its columns.' });
  v2({ id: 'k4l_hslide_columns', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Neighbouring Letters Then Written Down Columns',
    layers: [hslide(), route(COLS_WRITE)],
    motive: 'The classical Slidefair (neighbouring letters as pairs, one keyword letter per pair), then the result written down the columns: the two letters of each pair end up one above the other, so repeated pairs become repeated vertical bigrams at the grid width.',
    hint: 'Slidefair on neighbouring letters (letters 1-2, 3-4, ... with one keyword letter per pair), then the result is written down the columns of a grid and read off in rows.' });
  v2({ id: 'k4l_vslide_vig', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs Then Repeating Key',
    layers: [vslide({ width: 'shared' }), periodic(W)],
    motive: 'Slidefair on vertical pairs under a repeating key of the same width, which keeps every column\'s pairs together.',
    hint: 'Slidefair on vertical pairs of the grid, then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_vslide_row_step', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs Then Key Stepped Each Row',
    layers: [vslide({ width: 'shared' }), tableau(ROWS)],
    motive: 'Slidefair on vertical pairs, then a key stepped each row.',
    hint: 'Slidefair on vertical pairs of the grid, then every grid row is shifted by a fixed step more than the row before.' });
  v2({ id: 'k4l_vslidegap_columns', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Letters Rows Apart Then Written Down Columns',
    layers: [vslidegap({ width: 'shared' }), route(COLS_WRITE)],
    motive: 'Slidefair on letters two or three rows apart (21 letters apart in rows of 7), then the column rewrite.',
    hint: 'Slidefair on pairs of letters two or three grid rows apart (one key letter per column), then the result is written down the columns of the grid and read off in rows.' });
  v2({ id: 'k4l_vslide_colwrite', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Vertical Pairs Then Down Keyed Columns',
    layers: [vslide({ width: 'shared' }), colwrite()],
    motive: 'Slidefair on vertical pairs, then the result written down the columns taken in keyword order.',
    hint: 'Slidefair on vertical pairs of the grid, then the result is written down the columns of the grid in keyword order and read off in rows.' });

  // plaintext grid autokey
  v2({ id: 'k4l_pt_autokey_row_step', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Plaintext Grid Autokey Then Key Stepped Each Row',
    layers: [autokey({ feedback: 'pt' }), tableau(ROWS)],
    motive: 'Each letter keyed by the plaintext letter above it, then a key stepped each row instead of a repeating key.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, then every grid row is shifted by a fixed step more than the row before.' });
  v2({ id: 'k4l_pt_autokey_rowkey', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Plaintext Grid Autokey Then Row-Shifted Repeating Key',
    layers: [autokey({ feedback: 'pt' }), rowkey()],
    motive: 'The plaintext grid autokey under a repeating key shifted row by row by a second keyword.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, then a repeating key as long as the grid is wide, shifted on every row by the next letter of a row keyword.' });
  v2({ id: 'k4l_pt_autokey_2d_vig', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Way Plaintext Grid Autokey Then Repeating Key',
    layers: [autokey({ feedback: 'pt', left: true }), periodic(W)],
    motive: 'The plaintext grid autokey with one column keyed by the plaintext letter to its left instead of the one above, then a repeating key.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, except one chosen column keyed by the plaintext letter to its left; then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_pt_fib_autokey_vig', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Row Plaintext Grid Autokey Then Repeating Key',
    layers: [autokey2({ feedback: 'pt' }), periodic(W)],
    motive: 'Each letter keyed by the sum of the two plaintext letters above it (one and two rows up), then a repeating key: two outputs one row apart agree when the plaintext letters three rows apart do.',
    hint: 'Each letter is keyed by the sum of the plaintext letters one and two grid rows up (the first rows by the primer), then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_pt_autokey_columns', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Plaintext Grid Autokey Then Written Down Columns',
    layers: [autokey({ feedback: 'pt' }), route(COLS_WRITE)],
    motive: 'The plaintext grid autokey, then the result written down the columns of a grid of the same width and read in rows (Written Down Columns Then Plaintext Grid Autokey in the other order).',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, then the result is written down the columns of the grid and read off in rows.' });
  v2({ id: 'k4l_pt_autokey_cols_read', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Plaintext Grid Autokey Then Read Down Columns',
    layers: [autokey({ feedback: 'pt' }), route(COLS_READ)],
    motive: 'The plaintext grid autokey, then the grid read off down its columns: letters keyed one above the other become neighbours.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, then the grid (filled in rows) is read off down its columns.' });

  // second round: the column rewrites that made the first round K4-like, on the other first steps
  v2({ id: 'k4l_ptchain_colwrite_vig', parent: 'k4l_chain_route_vig', family: 'grid feedback', label: 'K4-like: Plaintext-Chained Letters Down Keyed Columns Then Repeating Key',
    layers: [autokey({ feedback: 'pt', lag: 1 }), colwrite(), periodic(W)],
    motive: 'The plaintext chain written down the columns in keyword order, then a repeating key.',
    hint: 'Each letter keyed by the plaintext letter before it, written down the columns of a grid in keyword order and read in rows, then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_mtb_vig_columns', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Back, Repeating Key, Written Down Columns',
    layers: [existing('move_to_back', 'Move-to-Back substitution'), periodic(W), route(COLS_WRITE)],
    motive: 'Move-to-back under a repeating key, then the column rewrite.',
    hint: 'Move-to-Back substitution, then a repeating key as long as the grid is wide, then the result is written down the columns of the grid and read off in rows.' });
  v2({ id: 'k4l_mtb_vig_cols_read', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Back, Repeating Key, Read Down Columns',
    layers: [existing('move_to_back', 'Move-to-Back substitution'), periodic(W), route(COLS_READ)],
    motive: 'Move-to-back under a repeating key, then the grid read down its columns: each column is one alphabet, so its letters come out together.',
    hint: 'Move-to-Back substitution, then a repeating key as long as the grid is wide, then the grid (filled in rows) is read off down its columns.' });
  v2({ id: 'k4l_mtf_vig_cols_read', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Move-to-Front, Repeating Key, Read Down Columns',
    layers: [existing('move_to_front', 'Move-to-Front substitution'), periodic(W), route(COLS_READ)],
    motive: 'Move-to-front under a repeating key, then the grid read down its columns.',
    hint: 'Move-to-Front substitution, then a repeating key as long as the grid is wide, then the grid (filled in rows) is read off down its columns.' });
  v2({ id: 'k4l_mtb_row_step_columns', parent: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Move-to-Back, Key Stepped Each Row, Written Down Columns',
    layers: [existing('move_to_back', 'Move-to-Back substitution'), tableau(ROWS), route(COLS_WRITE)],
    motive: 'Move-to-Back Then Key Stepped Each Row, with the result written down the columns of the grid and read in rows.',
    hint: 'Move-to-Back substitution, then every grid row is shifted by a fixed step more than the row before, then the result is written down the columns and read off in rows.' });
  v2({ id: 'k4l_mtf_row_step_columns', parent: 'k4l_mtb_row_step', family: 'stateful + mask', label: 'K4-like: Move-to-Front, Key Stepped Each Row, Written Down Columns',
    layers: [existing('move_to_front', 'Move-to-Front substitution'), tableau(ROWS), route(COLS_WRITE)],
    motive: 'Move-to-Front, a key stepped each row, then the column rewrite.',
    hint: 'Move-to-Front substitution, then every grid row is shifted by a fixed step more than the row before, then the result is written down the columns and read off in rows.' });
  v2({ id: 'k4l_colmtf_vig_cols_read', parent: 'k4l_mtf_vig', family: 'stateful + mask', label: 'K4-like: Column Move-to-Front, Repeating Key, Read Down Columns',
    layers: [colmt({ end: 'front', width: 'shared' }), periodic(W), route(COLS_READ)],
    motive: 'One move-to-front alphabet per column under a repeating key, then the grid read down its columns: a letter that recurs down a column gives a doubled letter.',
    hint: 'Each grid column keeps its own move-to-front alphabet; then a repeating key as long as the grid is wide; then the grid is read off down its columns.' });
  v2({ id: 'k4l_vslidegap_cols_read', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Letters Rows Apart Then Read Down Columns',
    layers: [vslidegap({ width: 'shared' }), route(COLS_READ)],
    motive: 'Slidefair on letters two or three rows apart, then the grid read down its columns.',
    hint: 'Slidefair on pairs of letters two or three grid rows apart, then the grid (filled in rows) is read off down its columns.' });
  v2({ id: 'k4l_hslide_cols_read', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Slidefair on Neighbouring Letters Then Read Down Columns',
    layers: [hslide(), route(COLS_READ)],
    motive: 'The classical Slidefair, then the grid read down its columns.',
    hint: 'Slidefair on neighbouring letters (one keyword letter per pair), then the grid (filled in rows) is read off down its columns.' });
  v2({ id: 'k4l_chain_vslide', parent: 'k4l_vslide_columns', family: 'vertical digraphs', label: 'K4-like: Chained Letters Then Slidefair on Vertical Pairs',
    layers: [autokey({ feedback: 'ct', lag: 1 }), vslide({ width: 'shared' })],
    motive: 'Two of the six schemes\' first steps in a row: the chain, then Slidefair on vertical pairs of the grid.',
    hint: 'Chained letters (each keyed by the ciphertext letter before it), then Slidefair on vertical pairs of the grid.' });
  v2({ id: 'k4l_pt_fib_autokey_columns', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Row Plaintext Grid Autokey Then Written Down Columns',
    layers: [autokey2({ feedback: 'pt' }), route(COLS_WRITE)],
    motive: 'The two-row plaintext autokey, then the column rewrite.',
    hint: 'Each letter is keyed by the sum of the plaintext letters one and two grid rows up, then the result is written down the columns of the grid and read off in rows.' });
  v2({ id: 'k4l_pt_fib_autokey_cols_read', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Row Plaintext Grid Autokey Then Read Down Columns',
    layers: [autokey2({ feedback: 'pt' }), route(COLS_READ)],
    motive: 'The two-row plaintext autokey, then the grid read down its columns.',
    hint: 'Each letter is keyed by the sum of the plaintext letters one and two grid rows up, then the grid (filled in rows) is read off down its columns.' });
  v2({ id: 'k4l_pt_autokey_2d_cols_read', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Way Plaintext Grid Autokey Then Read Down Columns',
    layers: [autokey({ feedback: 'pt', left: true }), route(COLS_READ)],
    motive: 'The two-way plaintext grid autokey, then the grid read down its columns.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, except one column keyed by the plaintext letter to its left; then the grid is read off down its columns.' });
  v2({ id: 'k4l_pt_autokey_2d_columns', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Way Plaintext Grid Autokey Then Written Down Columns',
    layers: [autokey({ feedback: 'pt', left: true }), route(COLS_WRITE)],
    motive: 'The two-way plaintext grid autokey, then the column rewrite.',
    hint: 'Each letter is keyed by the plaintext letter one grid row up, except one column keyed by the plaintext letter to its left; then the result is written down the columns and read off in rows.' });
  v2({ id: 'k4l_ct_fib_autokey_vig', parent: 'k4l_pt_autokey_vig', family: 'grid feedback', label: 'K4-like: Two-Row Grid Autokey Then Repeating Key',
    layers: [autokey2({ feedback: 'ct' }), periodic(W)],
    motive: 'Each letter keyed by the sum of the two ciphertext letters above it, then a repeating key.',
    hint: 'Each letter is keyed by the sum of the ciphertext letters one and two grid rows up (the first rows by the primer), then a repeating key as long as the grid is wide.' });
  v2({ id: 'k4l_chain_row_step_columns', parent: 'k4l_chain_row_step', family: 'grid feedback', label: 'K4-like: Chained Letters, Key Stepped Each Row, Written Down Columns',
    layers: [autokey({ feedback: 'ct', lag: 1 }), tableau(ROWS), route(COLS_WRITE)],
    motive: 'Chained Letters Then Key Stepped Each Row, with the result written down the columns of the grid and read in rows: the doubled letters inside each row become repeats one row apart.',
    hint: 'Chained letters, then every grid row is shifted by a fixed step more than the row before, then the result is written down the columns of the grid and read off in rows.' });
  v2({ id: 'k4l_chain_row_step_cols_read', parent: 'k4l_chain_row_step', family: 'grid feedback', label: 'K4-like: Chained Letters, Key Stepped Each Row, Read Down Columns',
    layers: [autokey({ feedback: 'ct', lag: 1 }), tableau(ROWS), route(COLS_READ)],
    motive: 'Chained Letters Then Key Stepped Each Row, with the grid then read down its columns.',
    hint: 'Chained letters, then every grid row is shifted by a fixed step more than the row before, then the grid is read off down its columns.' });

  const byId = {};
  SCHEMES.forEach((s) => { byId[s.id] = s; });

  // Registration. This copy registers the schemes whose test ciphers matched the K4 ciphertext's
  // features clearly more often than random text does (kryptos-classifier/k4-like-ciphers/report.html).
  // Every other scheme defined above stays available through CipherLib.k4like.byId; set ONLY = null to register them all.
  const ONLY = [
    'k4l_vig_columns_read',
    'k4l_vig_columnar',
    'k4l_grid_autokey_2d',
    'k4l_chain_route',
    'k4l_vig_columns_write',
    'k4l_route_ct_autokey',
    'k4l_columns_vhill',
    'k4l_ct_autokey',
    'k4l_columns_row_step',
    'k4l_columns_pt_autokey',
    'k4l_chain_route_vig',
    'k4l_vslide_columns',
    'k4l_ct_autokey_vig',
    'k4l_grid_autokey_2d_vig',
    'k4l_frac_ct_autokey',
    'k4l_chain',
    'k4l_pt_autokey_vig',
    'k4l_mtb_row_step',
    'k4l_interrupted_key',
    'k4l_q3_route',
    'k4l_chain_row_step',
    'k4l_mtf_vig',
    'k4l_vslidegap_cols_read',
    'k4l_chain_colwrite_vig',
    'k4l_chain_row_step_columns',
    'k4l_vslide_colwrite',
    'k4l_mtb_row_step_columns',
    'k4l_vslidegap_columns',
    'k4l_mtf_vig_cols_read',
    'k4l_pt_fib_autokey_vig',
    'k4l_hslide_columns',
    'k4l_pt_autokey_2d_vig',
    'k4l_pt_autokey_cols_read',
    'k4l_colmtf_vig_cols_read',
    'k4l_chain_route_row_step',
    'k4l_pt_autokey_2d_cols_read',
    'k4l_pt_autokey_columns',
    'k4l_hslide_cols_read',
    'k4l_vslide_cols_read',
    'k4l_pt_fib_autokey_cols_read',
    'k4l_mtf_vig_columns',
  ];
  SCHEMES.forEach((s) => {
    if (ONLY && ONLY.indexOf(s.id) < 0) return;
    if (CIPHERS[s.id]) throw new Error(`duplicate cipher id ${s.id}`);
    CIPHERS[s.id] = s;
  });

  L.k4like = {
    SCHEMES, byId, makeScheme, TEXTS, THEME_WORDS, THEME_WORDS_7, KA, T_ORIGIN, ROUTES, lamps,
    layers: { interrupted, chainadd, periodic, running, autokey, autokey2, tableau, rowkey, clock, mono, columnar, colwrite, route, skip, frac, vhill, vslide, vslidegap, hslide, colmt, interleave, existing },
  };
})(typeof window !== 'undefined' ? window : globalThis);
