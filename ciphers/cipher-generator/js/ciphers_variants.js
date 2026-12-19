// ============================================================================
// Solitaire / Chaocipher variant family: 44 cipher types built around
// Solitaire (Pontifex) and Chaocipher: Double Splice, plus five related
// published schemes. They were first written for the kryptos-classifier
// project's model-13 (which trained one classifier per type on data made by
// this generator); this is the generator's own copy, with manual key entry,
// hints and visualizer traces added. Labels, key objects and key-information
// strings are unchanged, so the CSVs this tool writes match that data.
//
// Three groups:
//   * Solitaire family (18): Schneier's deck machinery with one step changed
//     (joker moves, cuts, output rule, deck size, card values, combination
//     rule, message feedback), a deck-driven substitution, and Mirdek
//     without its IV.
//   * Chaocipher family (21): Byrne's two-disk machine with one step changed
//     (splice count / point / extraction, rotation offsets, which disks
//     move, reading window, resets, keyed schedules), plus Chaocipher used
//     inside compositions (two machines in series, Vigenere before or after,
//     a position shift after, output-feedback keystream).
//   * Related published schemes (5): RC4 and Spritz on a 26-letter state,
//     ElsieFour (LC4), a Kryha-style irregular-stepping disk, and a single
//     stepping rotor (Hebern).
//
// Each descriptor has the usual shape (see the header of js/ciphers.js) plus:
//   group      'solitaire' | 'chaocipher' | 'related'
//   hint       description shown under the key fields in manual mode
//   trace(pt, key)  per-letter record of the machine's state, made by the
//              same code path encrypt() runs (js/visualizer_variants.js draws
//              it, so the drawing cannot drift from the cipher)
//   vizKind    which visualizer adapter draws the trace
//   formula    the visualizer's formula line
//   sample     a fixed key (and optional plaintext) for the visualizer
//   normalizeText(raw)  (LC4 only) input normalizer for its 36-symbol
//              alphabet; every other cipher takes letters A-Z only
//
// Every cipher here is a real invertible cipher: decrypt(encrypt(p)) == p
// (checked by scripts/test_ciphers.js).
// ============================================================================

(function (global) {
  'use strict';

  const L = global.CipherLib;
  const {
    CIPHERS, ALPHABET, mod, letterNum, numLetter, onlyLetters, shuffled, randInt, randChoice,
    keyedAlphabet26, pickDictionaryWord, chaoRotate, chaoRemoveInsert, mirdekSetup, mirdekCountedCut,
    mirdekCountedCutWithTrace, mirdekLetterSearch, mirdekDealN, mirdekVal,
  } = L;

  function register(def) {
    if (CIPHERS[def.id]) throw new Error(`duplicate cipher id ${def.id}`);
    CIPHERS[def.id] = def;
  }

  // ---------------------------------------------------------------------
  // Key helpers
  // ---------------------------------------------------------------------
  const randomAlphabet = () => shuffled(ALPHABET.split('')).join('');
  const randomPassphrase = () => pickDictionaryWord(6, 10) + pickDictionaryWord(6, 10);

  function parseAlphabet(raw, name) {
    const a = onlyLetters(raw);
    if (a.length !== 26 || new Set(a).size !== 26) throw new Error(`${name} must contain exactly the 26 letters A-Z, each once.`);
    return a;
  }
  function parseIntIn(raw, name, lo, hi) {
    const s = String(raw == null ? '' : raw).trim();
    const n = /^-?\d+$/.test(s) ? parseInt(s, 10) : NaN;
    if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(`${name} must be an integer from ${lo} to ${hi}.`);
    return n;
  }
  // Numbers separated by dashes, commas or spaces, e.g. "1-3-2".
  function parseIntList(raw, name, lo, hi) {
    const s = String(raw == null ? '' : raw).trim();
    if (!/^\d+([\s,.-]+\d+)*$/.test(s)) throw new Error(`${name} must be a list of integers ${lo}-${hi}, separated by dashes (e.g. 1-3-2).`);
    const nums = s.split(/[\s,.-]+/).map((x) => parseInt(x, 10));
    if (nums.some((v) => v < lo || v > hi)) throw new Error(`Every entry of ${name} must be from ${lo} to ${hi}.`);
    return nums;
  }
  function parsePassphrase(raw) {
    const p = onlyLetters(raw);
    if (!p) throw new Error('Passphrase must not be empty.');
    return p;
  }

  const PASSPHRASE_FIELD = { name: 'passphrase', label: 'Passphrase (keys the deck)', type: 'textarea', placeholder: 'e.g. a long, hard-to-guess phrase' };
  const LEFT_FIELD = { name: 'leftAlphabet', label: 'Left disk alphabet (ciphertext), 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' };
  const RIGHT_FIELD = { name: 'rightAlphabet', label: 'Right disk alphabet (plaintext), 26 letters', type: 'text', placeholder: 'e.g. SGLBIZHJMFTRXAVKNQPDWYCUOE' };

  // Sample keys for the visualizer. The Chaocipher pair is the one the
  // built-in Chaocipher sample uses (a dcode.gr test vector); the second
  // pair is the key of Byrne's own Exhibit 1, as published in Moshe
  // Rubin's "Chaocipher Revealed: The Algorithm" (2010).
  const SAMPLE_LEFT = 'XLEMFHIWOVNYRUDQCJPASGBTKZ';
  const SAMPLE_RIGHT = 'SGLBIZHJMFTRXAVKNQPDWYCUOE';
  const SAMPLE_LEFT2 = 'HXUCZVAMDSLKPEFJRIGTWOBNYQ';
  const SAMPLE_RIGHT2 = 'PTLNBQDEOYSFAVZKGJRIHWXUMC';

  // ===========================================================================
  // Solitaire family
  // ===========================================================================
  const SUIT_SYMBOLS = ['♣', '♦', '♥', '♠'];
  const RANK_LABELS = ['A', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'J', 'Q', 'K'];
  // Card number -> short label ("10♥", "JOKER A"); cards above nCards are jokers.
  function variantCardLabel(c, nCards, oneJoker) {
    if (c > nCards) return oneJoker ? 'JOKER' : (c === nCards + 1 ? 'JOKER A' : 'JOKER B');
    return RANK_LABELS[(c - 1) % 13] + SUIT_SYMBOLS[Math.floor((c - 1) / 13)];
  }

  // Generic deck machine. Cards 1..nCards are ordinary cards; jokers are
  // nCards+1 (A) and nCards+2 (B; absent with oneJoker). Options:
  //   moves      [a, b]   joker A / B move-down distances
  //   tripleCut  bool     triple cut around the jokers (one joker: swap the
  //                       parts above and below it)
  //   countCut   'bottom' | 'none' | 'double' (bottom value, then top value)
  //   output     'count_top' (Schneier) | 'top' | 'bottom_count'
  //   jokerOut   'skip' (Schneier) | 'value' (joker gives a keystream value)
  //   value      'mod26' (Schneier: 1-26) | 'rank' (1-13)
  //   pairs      1 | 2    keystream = sum of this many consecutive outputs
  //   cardLabel  fn       label for trace text (default: playing cards)
  // With every option at its default this is exactly Schneier's Solitaire
  // (checked against CIPHERS.solitaire in scripts/test_ciphers.js).
  function solMachine(o) {
    const nCards = o.nCards || 52;
    const JA = nCards + 1, JB = nCards + 2;
    const jokers = o.oneJoker ? [JA] : [JA, JB];
    const size = nCards + jokers.length;
    const moves = o.moves || [1, 2];
    const countMode = o.countCut || 'bottom';
    const outputMode = o.output || 'count_top';
    const jokerMode = o.jokerOut || 'skip';
    const valueMode = o.value || 'mod26';
    const isJoker = (c) => c > nCards;
    const cutValue = (c) => (isJoker(c) ? nCards + 1 : c);
    const label = o.cardLabel || ((c) => variantCardLabel(c, nCards, !!o.oneJoker));

    function moveJoker(deck, j, steps) {
      for (let s = 0; s < steps; s++) {
        const idx = deck.indexOf(j);
        let ni = idx + 1;
        if (ni >= size) ni = 1;
        deck.splice(idx, 1);
        deck.splice(ni, 0, j);
      }
    }
    function tripleCut(deck) {
      if (jokers.length === 1) {
        const i = deck.indexOf(JA);
        return deck.slice(i + 1).concat([JA], deck.slice(0, i));
      }
      const ia = deck.indexOf(JA), ib = deck.indexOf(JB);
      const lo = Math.min(ia, ib), hi = Math.max(ia, ib);
      return deck.slice(hi + 1).concat(deck.slice(lo, hi + 1)).concat(deck.slice(0, lo));
    }
    function countCut(deck, n) {
      if (n === undefined) n = cutValue(deck[size - 1]);
      n = n % size;
      if (n === 0 || n >= size - 1) return deck.slice();
      return deck.slice(n, size - 1).concat(deck.slice(0, n)).concat([deck[size - 1]]);
    }
    function setDeck(deck, d) { for (let i = 0; i < size; i++) deck[i] = d[i]; }
    // One mixing round, in place; `t` (trace only) collects a description.
    function mixRound(deck, t) {
      moveJoker(deck, JA, moves[0]);
      if (jokers.length > 1) moveJoker(deck, JB, moves[1]);
      if (t) t.ops.push(jokers.length > 1 ? `Move Joker A down ${moves[0]}, Joker B down ${moves[1]}.` : `Move the joker down ${moves[0]}.`);
      let d;
      if (o.tripleCut === false) {
        d = deck.slice();
        if (t) t.ops.push('No triple cut (this variant drops it).');
      } else {
        d = tripleCut(deck);
        if (t) t.ops.push(jokers.length > 1 ? 'Triple cut around the jokers.' : 'Swap the cards above and below the joker.');
      }
      if (countMode === 'none') {
        if (t) t.ops.push('No count cut (this variant drops it).');
      } else {
        const bottom = d[size - 1];
        d = countCut(d);
        if (t) t.ops.push(`Count cut by the bottom card ${label(bottom)} (value ${cutValue(bottom)}).`);
        if (countMode === 'double') {
          const top = d[0];
          d = countCut(d, cutValue(top));
          if (t) t.ops.push(`Second count cut by the new top card ${label(top)} (value ${cutValue(top)}).`);
        }
      }
      setDeck(deck, d);
    }
    function outputIndex(deck) {
      if (outputMode === 'top') return 0;
      if (outputMode === 'bottom_count') return (size - 1 - cutValue(deck[size - 1]) % size + size) % size;
      return cutValue(deck[0]) % size;
    }
    function describeOutput(deck, idx, c) {
      if (outputMode === 'top') return `Output = the top card itself, ${label(c)}.`;
      if (outputMode === 'bottom_count') {
        const b = deck[size - 1];
        return `Bottom card ${label(b)} (value ${cutValue(b)}): count up that many from the bottom → ${label(c)}.`;
      }
      const top = deck[0];
      return `Top card ${label(top)} (value ${cutValue(top)}): count down that many → card ${idx + 1}, ${label(c)}.`;
    }
    function cardValue(c) {
      if (valueMode === 'rank') return ((c - 1) % 13) + 1;
      return ((c - 1) % 26) + 1;
    }
    // Runs rounds until one yields a keystream value; `rounds` (trace only)
    // receives every round, including any skipped for a joker output.
    function nextValue(deck, rounds) {
      for (let guard = 0; guard < 2000; guard++) {
        const t = rounds ? { ops: [] } : null;
        mixRound(deck, t);
        const idx = outputIndex(deck);
        const c = deck[idx];
        const skip = isJoker(c) && jokerMode === 'skip';
        if (t) {
          t.deck = deck.slice(); t.outIdx = idx; t.card = c; t.skipped = skip;
          t.ops.push(describeOutput(deck, idx, c) + (skip ? '  A joker: no output, so the round is repeated.' : `  Keystream value ${cardValue(c)}.`));
          if (!skip) t.value = cardValue(c);
          rounds.push(t);
        }
        if (skip) continue;
        return cardValue(c);
      }
      throw new Error('Solitaire variant: too many joker outputs.');
    }
    function next(deck, rounds) {
      let v = 0;
      for (let k = 0; k < (o.pairs || 1); k++) v += nextValue(deck, rounds);
      return v;
    }
    function unkeyed() { const d = []; for (let i = 1; i <= size; i++) d.push(i); return d; }
    // Schneier's keying method 3, run with the variant's own round.
    function keyDeck(pass) {
      const deck = unkeyed();
      for (const ch of pass) {
        mixRound(deck, null);
        setDeck(deck, countCut(deck, letterNum(ch) + 1));
      }
      return deck;
    }
    return { size, nCards, oneJoker: !!o.oneJoker, isJoker, cutValue, label, keyDeck, next, countCut, mixRound, setDeck };
  }

  const SOL_COMBINE = {
    add: { enc: (x, k) => x + k, dec: (y, k) => y - k, formula: 'C = P + K (mod 26)' },
    sub: { enc: (x, k) => x - k, dec: (y, k) => y + k, formula: 'C = P − K (mod 26)' },
    beaufort: { enc: (x, k) => k - x, dec: (y, k) => k - y, formula: 'C = K − P (mod 26); the same operation decrypts' },
  };

  // combine: 'add' (Schneier) | 'beaufort' (C = K - P) | 'sub' (C = P - K)
  // feedback: 'pt' | 'ct' - an extra count cut by the message letter's
  // value (A=1..Z=26) after every letter (Schneier's keying step, kept
  // running during encryption: an autokey Solitaire)
  function solVariant(id, label, opts, change) {
    const m = solMachine(opts);
    const comb = SOL_COMBINE[opts.combine || 'add'];
    function run(text, key, decrypt, trace) {
      const deck = m.keyDeck(key.passphrase);
      if (trace) trace.initialDeck = deck.slice();
      let out = '';
      for (const ch of text) {
        const rounds = trace ? [] : null;
        const k = m.next(deck, rounds);
        const x = letterNum(ch);
        const y = mod(decrypt ? comb.dec(x, k) : comb.enc(x, k), 26);
        out += numLetter(y);
        let feedback = null;
        if (opts.feedback === 'pt' || opts.feedback === 'ct') {
          const fb = opts.feedback === 'pt' ? (decrypt ? y : x) : (decrypt ? x : y);
          m.setDeck(deck, m.countCut(deck, fb + 1));
          if (trace) feedback = { letter: numLetter(fb), n: fb + 1, deck: deck.slice() };
        }
        if (trace) trace.steps.push({ ptChar: decrypt ? numLetter(y) : ch, ctChar: decrypt ? ch : numLetter(y), k, rounds, feedback });
      }
      return out;
    }
    const kText = opts.pairs === 2 ? 'K = the sum of two consecutive output values'
      : opts.value === 'rank' ? "K = the output card's rank (A=1 .. K=13)"
        : opts.jokerOut === 'value' ? "K = the output card's 1-26 value (Joker A = 1, Joker B = 2)"
          : "K = the output card's 1-26 value";
    const fbText = opts.feedback ? `  Then an extra count cut by the ${opts.feedback === 'pt' ? 'plaintext' : 'ciphertext'} letter's value (A=1..Z=26).` : '';
    register({
      id, label, group: 'solitaire', vizKind: 'solitaire_deck',
      hint: `Solitaire (Pontifex) with one change: ${change} Everything else is Schneier's algorithm, including the passphrase keying (his method 3, run with this variant's own round).`,
      formula: `${kText}.  ${comb.formula}.${fbText}`,
      deck: { nCards: m.nCards, size: m.size, oneJoker: m.oneJoker, label: m.label, feedback: opts.feedback || null, combine: opts.combine || 'add' },
      fields: [PASSPHRASE_FIELD],
      randomKey() { const p = randomPassphrase(); return { key: { passphrase: p }, values: { passphrase: p } }; },
      keyFromValues(values) { return { passphrase: parsePassphrase(values.passphrase) }; },
      keyInfo(key) { return `passphrase=${key.passphrase}`; },
      encrypt(pt, key) { return run(pt, key, false, null); },
      decrypt(ct, key) { return run(ct, key, true, null); },
      trace(pt, key) { const tr = { steps: [] }; run(pt, key, false, tr); return tr; },
      // schneier.com's own "Sample 3" passphrase, as for Solitaire itself.
      sample: { values: { passphrase: 'CRYPTONOMICON' } },
    });
  }

  solVariant('solitaire_beaufort', 'Solitaire: Beaufort Combination', { combine: 'beaufort' },
    'the keystream is combined as C = K − P (Beaufort, self-reciprocal) instead of C = P + K.');
  solVariant('solitaire_variant_beaufort', 'Solitaire: Subtractive Combination', { combine: 'sub' },
    'the keystream is combined as C = P − K (Solitaire decryption used to encrypt).');
  solVariant('solitaire_joker_moves_2_3', 'Solitaire: Joker Moves 2 and 3', { moves: [2, 3] },
    'Joker A moves down 2 cards and Joker B 3 (instead of 1 and 2).');
  solVariant('solitaire_joker_moves_2_1', 'Solitaire: Joker Moves Swapped', { moves: [2, 1] },
    'Joker A moves down 2 cards and Joker B 1 (the two jokers\' moves swapped).');
  solVariant('solitaire_no_count_cut', 'Solitaire: No Count Cut', { countCut: 'none' },
    'the count cut is dropped; each round is joker moves and the triple cut only.');
  solVariant('solitaire_no_triple_cut', 'Solitaire: No Triple Cut', { tripleCut: false },
    'the triple cut is dropped; each round is joker moves and the count cut only.');
  solVariant('solitaire_double_count_cut', 'Solitaire: Double Count Cut', { countCut: 'double' },
    'a second count cut, by the new top card\'s value, follows the usual count cut by the bottom card.');
  solVariant('solitaire_top_card_output', 'Solitaire: Top Card Output', { output: 'top' },
    'the output card is the top card itself (no counting down by the top card\'s value).');
  solVariant('solitaire_bottom_count_output', 'Solitaire: Count Up From Bottom', { output: 'bottom_count' },
    'the output card is found by counting up from the bottom by the bottom card\'s value.');
  solVariant('solitaire_jokers_no_skip', 'Solitaire: Jokers Not Skipped', { jokerOut: 'value' },
    'a joker output card is used (Joker A = 1, Joker B = 2) instead of being skipped.');
  solVariant('solitaire_half_deck', 'Solitaire: 26-Card Deck', { nCards: 26 },
    'a 28-card deck: one suit pair (26 cards) plus two jokers (joker value 27).');
  solVariant('solitaire_one_joker', 'Solitaire: One Joker', { oneJoker: true },
    '53 cards with a single joker; the triple cut becomes a swap of the parts above and below the joker.');
  solVariant('solitaire_rank_only', 'Solitaire: Card Rank Keystream', { value: 'rank' },
    'each output card contributes only its rank (A=1 .. K=13), so the keystream takes 13 values.');
  solVariant('solitaire_two_card_sum', 'Solitaire: Two-Card Sum', { pairs: 2 },
    'each keystream letter is the sum of two consecutive Solitaire outputs.');
  solVariant('solitaire_pt_autokey', 'Solitaire: Plaintext Feedback', { feedback: 'pt' },
    'after every letter the deck gets an extra count cut by the plaintext letter\'s value (A=1..Z=26): an autokey Solitaire.');
  solVariant('solitaire_ct_autokey', 'Solitaire: Ciphertext Feedback', { feedback: 'ct' },
    'after every letter the deck gets an extra count cut by the ciphertext letter\'s value (A=1..Z=26).');

  // --- Solitaire deck as a dynamic substitution (hybrid) --------------------
  // A 26-card letter deck (A..Z) plus two jokers is mixed by the Solitaire
  // round after every letter; the ciphertext letter is the card lying
  // immediately below the plaintext letter's card (cyclically, jokers
  // skipped). The deck plays the role of a Chaocipher disk, the Solitaire
  // round that of its splice.
  (function () {
    const letterLabel = (c) => (c > 26 ? (c === 27 ? 'JOKER A' : 'JOKER B') : ALPHABET[c - 1]);
    const m = solMachine({ nCards: 26, cardLabel: letterLabel });
    function run(text, key, dir, trace) {
      const deck = m.keyDeck(key.passphrase);
      if (trace) trace.initialDeck = deck.slice();
      let out = '';
      for (const ch of text) {
        const t = trace ? { ops: [] } : null;
        m.mixRound(deck, t);
        const from = deck.indexOf(letterNum(ch) + 1);
        let i = from, jokersPassed = 0;
        for (;;) {
          i = mod(i + dir, m.size);
          if (!m.isJoker(deck[i])) break;
          jokersPassed++;
        }
        const o = numLetter(deck[i] - 1);
        out += o;
        if (trace) trace.steps.push({ ptChar: ch, ctChar: o, deck: deck.slice(), ptIdx: from, ctIdx: i, jokersPassed, ops: t.ops });
      }
      return out;
    }
    register({
      id: 'solitaire_deck_successor', label: 'Solitaire: Deck Substitution', group: 'solitaire', vizKind: 'letter_deck',
      hint: 'A 28-card deck - one card per letter A-Z plus two jokers - is mixed by one Solitaire round (joker moves, triple cut, count cut) before every letter; the ciphertext letter is the card lying just below the plaintext letter\'s card (wrapping from the bottom to the top, jokers skipped). The deck plays the part of a Chaocipher disk and the Solitaire round that of its splice. Keyed by a passphrase, as Solitaire.',
      formula: 'Mix the deck (one Solitaire round).  C = the card just below P in the deck (cyclic, jokers skipped); decrypt: P = the card just above C.',
      deck: { nCards: 26, size: m.size, oneJoker: false, label: letterLabel },
      fields: [PASSPHRASE_FIELD],
      randomKey() { const p = randomPassphrase(); return { key: { passphrase: p }, values: { passphrase: p } }; },
      keyFromValues(values) { return { passphrase: parsePassphrase(values.passphrase) }; },
      keyInfo(key) { return `passphrase=${key.passphrase}`; },
      encrypt(pt, key) { return run(pt, key, +1, null); },
      decrypt(ct, key) { return run(ct, key, -1, null); },
      trace(pt, key) { const tr = { steps: [] }; run(pt, key, +1, tr); return tr; },
      sample: { values: { passphrase: 'CRYPTONOMICON' } },
    });
  })();

  // --- Mirdek without its IV -------------------------------------------------
  // Crowley's Mirdek with the per-message 25-letter IV replaced by a fixed
  // setup derived from the passphrase (its keyed alphabet) and not sent: the
  // ciphertext is exactly as long as the plaintext.
  (function () {
    function setup(pass) { return mirdekSetup(keyedAlphabet26(pass).slice(0, 25), pass); }
    register({
      id: 'mirdek_no_iv', label: 'Mirdek: No IV', group: 'solitaire', vizKind: 'mirdek',
      hint: 'Paul Crowley\'s Mirdek with its per-message initialization vector removed: the setup uses the first 25 letters of the passphrase\'s keyed alphabet in place of a random IV, and nothing is prepended, so the ciphertext is exactly as long as the plaintext (and every message under one passphrase starts from the same deck).',
      formula: 'Each letter: (1) a counted cut - draw Right’s top card, cut Left by its 1-26 value. (2) A letter search on Left for the plaintext letter; the number of cards dealt (as a letter, A=1) is the ciphertext.  Setup IV = the first 25 letters of the passphrase\'s keyed alphabet.',
      fields: [{ name: 'passphrase', label: 'Passphrase (keys the deck)', type: 'text', placeholder: 'e.g. a shared secret phrase' }],
      randomKey() { const p = randomPassphrase(); return { key: { passphrase: p }, values: { passphrase: p } }; },
      keyFromValues(values) { return { passphrase: parsePassphrase(values.passphrase) }; },
      keyInfo(key) { return `passphrase=${key.passphrase}`; },
      encrypt(pt, key) {
        let st = setup(key.passphrase), out = '';
        for (const ch of pt) {
          st = mirdekCountedCut(st);
          const r = mirdekLetterSearch(st.left, ch);
          st = { left: r.newLeft, right: st.right, discard: st.discard };
          out += ALPHABET[r.dealtCount - 1];
        }
        return out;
      },
      decrypt(ct, key) {
        let st = setup(key.passphrase), out = '';
        for (const ch of ct) {
          st = mirdekCountedCut(st);
          const r = mirdekDealN(st.left, mirdekVal(ch));
          st = { left: r.newLeft, right: st.right, discard: st.discard };
          out += r.lastCard;
        }
        return out;
      },
      // Same shape as the Mirdek visualizer's own state, so it can draw it.
      // Uses mirdekCountedCutWithTrace, which reaches the same state as
      // mirdekCountedCut (scripts/test_ciphers.js checks trace and
      // encrypt() agree letter for letter).
      trace(pt, key) {
        let st = setup(key.passphrase);
        const initialState = st;
        const steps = [];
        for (const ch of pt) {
          const cutTrace = mirdekCountedCutWithTrace(st);
          const dealt = mirdekLetterSearch(cutTrace.state.left, ch);
          const after = { left: dealt.newLeft, right: cutTrace.state.right, discard: cutTrace.state.discard };
          steps.push({ before: st, cutSteps: cutTrace.steps, afterCut: cutTrace.state, dealt, after, ptChar: ch, ctChar: ALPHABET[dealt.dealtCount - 1] });
          st = after;
        }
        return { initialState, steps };
      },
      sample: { values: { passphrase: 'KEYPHRASE' } },
    });
  })();

  // ===========================================================================
  // Chaocipher family
  // ===========================================================================
  // Generic two-disk machine. The plaintext letter is found at index i on
  // the right (plaintext) disk and the ciphertext letter read from the left
  // disk at i + read. Then, `reps` times: each moving disk is rotated so
  // index i + off comes to the zenith and spliced (remove at `ex`, reinsert
  // at `cut`). Byrne's Chaocipher: read 0, left {off 0, ex 1, cut 13},
  // right {off 1, ex 2, cut 13}, reps 1 (checked against CIPHERS.chaocipher,
  // and reps 2 against CIPHERS.chaocipher_double_splice, in
  // scripts/test_ciphers.js).
  //   spec.left/right  {off, ex, cut, move (default true), mode: 'splice' |
  //                    'mtf' (move used letter to front) | 'mtb' (to back)}
  //   spec.reps(t, i, p, key)  splices this step (default 1)
  //   spec.rot(t, key)    extra rotation added to i for the splice step
  //   spec.readKey        read the ciphertext key.read places past i
  //   spec.cutKey         both disks reinsert at key.cut instead of 13
  //   spec.reset          reinitialise the disks every `key.period` letters
  function chaoMachine(spec) {
    const Ls = Object.assign({ off: 0, ex: 1, cut: 13, move: true, mode: 'splice' }, spec.left || {});
    const Rs = Object.assign({ off: 1, ex: 2, cut: 13, move: true, mode: 'splice' }, spec.right || {});
    const read = spec.read || 0;
    // One disk's permutation; `rec` (trace only) collects what moved.
    function stepWheel(w, s, i, cut, name, rec) {
      if (!s.move) { if (rec) rec.ops.push(`${name} stays fixed`); return w; }
      if (s.mode === 'mtf' || s.mode === 'mtb') {
        const a = w.slice();
        const x = a.splice(i, 1)[0];
        if (s.mode === 'mtf') a.unshift(x); else a.push(x);
        if (rec) { rec.ops.push(`${name}: '${x}' (position ${i}) moves to the ${s.mode === 'mtf' ? 'front' : 'back'}`); rec.moved[name].push(x); }
        return a;
      }
      const r = chaoRotate(w, i + s.off);
      if (rec) { rec.ops.push(`${name}: rotate position ${mod(i + s.off, 26)} to the zenith, then '${r[s.ex]}' moves from ${s.ex} to ${cut}`); rec.moved[name].push(r[s.ex]); }
      return chaoRemoveInsert(r, s.ex, cut);
    }
    // A running machine, one letter at a time (compositions feed it
    // letter by letter). `steps` (trace only) receives one record per letter.
    function start(key, steps) {
      const leftK = key.left.split(''), rightK = key.right.split('');
      let left = leftK.slice(), right = rightK.slice();
      const readOff = read + (spec.readKey ? key.read : 0);
      const cutL = spec.cutKey ? key.cut : Ls.cut, cutR = spec.cutKey ? key.cut : Rs.cut;
      let t = 0;
      return {
        step(ch, decrypt) {
          let reset = false;
          if (spec.reset && t > 0 && t % key.period === 0) { left = leftK.slice(); right = rightK.slice(); reset = true; }
          let i, o;
          if (!decrypt) { i = right.indexOf(ch); o = left[mod(i + readOff, 26)]; }
          else { i = mod(left.indexOf(ch) - readOff, 26); o = right[i]; }
          const p = decrypt ? right[i] : ch;
          const reps = spec.reps ? spec.reps(t, i, letterNum(p), key) : 1;
          const ii = spec.rot ? mod(i + spec.rot(t, key), 26) : i;
          const st = steps ? {
            t, left: left.slice(), right: right.slice(), i, readIdx: mod(i + readOff, 26), reps, ii, reset,
            inChar: p, outChar: decrypt ? ch : o, ops: [], moved: { LEFT: [], RIGHT: [] },
          } : null;
          for (let r = 0; r < reps; r++) {
            const rec = st ? { ops: [], moved: st.moved } : null;
            left = stepWheel(left, Ls, ii, cutL, 'LEFT', rec);
            right = stepWheel(right, Rs, ii, cutR, 'RIGHT', rec);
            if (st) st.ops.push((reps > 1 ? `Permutation ${r + 1} of ${reps}: ` : 'Permutation: ') + rec.ops.join(';  ') + '.');
          }
          if (st) { st.leftAfter = left.slice(); st.rightAfter = right.slice(); steps.push(st); }
          t++;
          return o;
        },
      };
    }
    function run(text, key, decrypt) {
      const s = start(key, null);
      let out = '';
      for (const ch of text) out += s.step(ch, decrypt);
      return out;
    }
    return { start, run };
  }

  // Text lines describing one machine step (plaintext-side letter in,
  // ciphertext-side letter out), for the visualizer's formula panel.
  function chaoStepLines(st, tag) {
    const pre = tag ? `${tag}: ` : '';
    const lines = [];
    if (st.reset) lines.push(`${pre}both disks are reset to the key alphabets before this letter.`);
    const where = st.readIdx === st.i ? `LEFT[${st.i}]` : `LEFT[${st.i} + offset] = LEFT[${st.readIdx}]`;
    lines.push(`${pre}'${st.inChar}' is at RIGHT[${st.i}]  →  ${where} = '${st.outChar}'.`);
    if (st.ii !== st.i) lines.push(`${pre}the rotation key turns the splice index from ${st.i} to ${st.ii}.`);
    st.ops.forEach((op) => lines.push(pre + op));
    return lines;
  }

  function chaoInfo(key, extraKeys) {
    let s = `left=${key.left} right=${key.right}`;
    for (const k of extraKeys || []) s += ` ${k}=${Array.isArray(key[k]) ? key[k].join('-') : key[k]}`;
    return s;
  }
  function chaoBaseKey(values) {
    return { left: parseAlphabet(values.leftAlphabet, 'Left disk alphabet'), right: parseAlphabet(values.rightAlphabet, 'Right disk alphabet') };
  }

  // extra = { fields, random() -> {key, values}, parse(values) -> key part,
  //           info: [key names shown in keyInfo], sample: values }
  function chaoVariant(id, label, spec, change, formula, extra) {
    const m = chaoMachine(spec);
    extra = extra || {};
    register({
      id, label, group: 'chaocipher', vizKind: 'chao',
      hint: `Chaocipher (John F. Byrne's two-disk machine) with one change: ${change}`,
      formula,
      fields: [LEFT_FIELD, RIGHT_FIELD].concat(extra.fields || []),
      randomKey() {
        const ex = extra.random ? extra.random() : { key: {}, values: {} };
        const left = randomAlphabet(), right = randomAlphabet();
        return { key: Object.assign({ left, right }, ex.key), values: Object.assign({ leftAlphabet: left, rightAlphabet: right }, ex.values) };
      },
      keyFromValues(values) { return Object.assign(chaoBaseKey(values), extra.parse ? extra.parse(values) : {}); },
      keyInfo(key) { return chaoInfo(key, extra.info); },
      encrypt(pt, key) { return m.run(pt, key, false); },
      decrypt(ct, key) { return m.run(ct, key, true); },
      trace(pt, key) {
        const steps = [];
        const s = m.start(key, steps);
        for (const ch of pt) s.step(ch, false);
        return {
          machines: [{ label: '', steps }],
          steps: steps.map((st) => ({ ptChar: st.inChar, ctChar: st.outChar, lines: chaoStepLines(st, '') })),
        };
      },
      sample: { values: Object.assign({ leftAlphabet: SAMPLE_LEFT, rightAlphabet: SAMPLE_RIGHT }, extra.sample || {}) },
    });
  }
  const cutNot13 = () => randChoice([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]);
  const BYRNE = 'LEFT rotates by i (position 1 → 13), RIGHT by i+1 (position 2 → 13)';

  chaoVariant('chaocipher_triple_splice', 'Chaocipher: Triple Splice', { reps: () => 3 },
    'Byrne\'s permutation is applied three times per letter (Double Splice applies it twice).',
    `i = index of P in RIGHT;  C = LEFT[i].  Then three times: ${BYRNE}.`);
  chaoVariant('chaocipher_double_splice_cut', 'Chaocipher: Double Splice, Moved Cut', { reps: () => 2, cutKey: true },
    'Double Splice with the splice\'s reinsertion point a key parameter (1-24) instead of Byrne\'s 13. Random keys never use 13; cut 13 is exactly Double Splice.',
    'i = index of P in RIGHT;  C = LEFT[i].  Then twice: LEFT rotates by i (position 1 → cut), RIGHT by i+1 (position 2 → cut).',
    {
      fields: [{ name: 'cutPosition', label: 'Splice reinsertion position (1-24; Byrne uses 13)', type: 'number', min: 1, max: 24 }],
      random() { const cut = cutNot13(); return { key: { cut }, values: { cutPosition: String(cut) } }; },
      parse(v) { return { cut: parseIntIn(v.cutPosition, 'Splice reinsertion position', 1, 24) }; },
      info: ['cut'], sample: { cutPosition: '7' },
    });
  chaoVariant('chaocipher_left_only', 'Chaocipher: Ciphertext Wheel Only', { right: { move: false } },
    'only the left (ciphertext) disk is permuted; the right (plaintext) disk stays fixed.',
    'i = index of P in RIGHT (fixed);  C = LEFT[i].  Then LEFT rotates by i (position 1 → 13); RIGHT never moves.');
  chaoVariant('chaocipher_right_only', 'Chaocipher: Plaintext Wheel Only', { left: { move: false } },
    'only the right (plaintext) disk is permuted; the left (ciphertext) disk stays fixed.',
    'i = index of P in RIGHT;  C = LEFT[i] (fixed).  Then RIGHT rotates by i+1 (position 2 → 13); LEFT never moves.');
  chaoVariant('chaocipher_swapped_disks', 'Chaocipher: Swapped Disk Rules', { left: { off: 1, ex: 2 }, right: { off: 0, ex: 1 } },
    'Byrne\'s two disk rules are exchanged: the extra rotation step and the second-position extraction move to the left (ciphertext) disk.',
    'i = index of P in RIGHT;  C = LEFT[i].  Then LEFT rotates by i+1 (position 2 → 13), RIGHT by i (position 1 → 13).');
  chaoVariant('chaocipher_counter_step', 'Chaocipher: Counter Step', { right: { off: -1 } },
    'the right (plaintext) disk rotates one step short of the used index instead of one past it.',
    'i = index of P in RIGHT;  C = LEFT[i].  Then LEFT rotates by i (position 1 → 13), RIGHT by i−1 (position 2 → 13).');
  chaoVariant('chaocipher_extra_step_2', 'Chaocipher: Two Extra Steps', { right: { off: 2 } },
    'the right (plaintext) disk rotates two steps past the used index instead of one.',
    'i = index of P in RIGHT;  C = LEFT[i].  Then LEFT rotates by i (position 1 → 13), RIGHT by i+2 (position 2 → 13).');
  chaoVariant('chaocipher_extract_shift', 'Chaocipher: Shifted Extraction', { left: { ex: 2 }, right: { ex: 3 } },
    'letters are pulled from zenith+2 (left disk) and zenith+3 (right disk) instead of zenith+1 and zenith+2.',
    'i = index of P in RIGHT;  C = LEFT[i].  Then LEFT rotates by i (position 2 → 13), RIGHT by i+1 (position 3 → 13).');
  chaoVariant('chaocipher_reverse_splice', 'Chaocipher: Reverse Splice', { left: { ex: 13, cut: 1 }, right: { ex: 13, cut: 2 } },
    'the splice runs backwards: the nadir letter (position 13) is pulled out and reinserted next to the zenith (position 1 on the left disk, 2 on the right).',
    'i = index of P in RIGHT;  C = LEFT[i].  Then LEFT rotates by i (position 13 → 1), RIGHT by i+1 (position 13 → 2).');
  chaoVariant('chaocipher_alternating_splice', 'Chaocipher: Alternating Single/Double', { reps: (t) => 1 + (t % 2) },
    'single and double splices alternate letter by letter (letters 1, 3, 5, ... get one, 2, 4, 6, ... get two).',
    `i = index of P in RIGHT;  C = LEFT[i].  Then once (odd positions) or twice (even positions): ${BYRNE}.`);
  chaoVariant('chaocipher_pt_parity_splice', 'Chaocipher: Plaintext-Driven Splices', { reps: (t, i, p) => 1 + (p % 2) },
    'plaintext letters A, C, E, ... get one splice and B, D, F, ... get two, so the plaintext steers the permutation count.',
    `i = index of P in RIGHT;  C = LEFT[i].  Then once (P = A, C, E, ...) or twice (P = B, D, F, ...): ${BYRNE}.`);
  chaoVariant('chaocipher_keyed_splices', 'Chaocipher: Keyed Splice Count', { reps: (t, i, p, key) => key.splices[t % key.splices.length] },
    'the number of splices per letter follows a short repeating key (random keys: 3-8 entries, each 1-3).',
    `i = index of P in RIGHT;  C = LEFT[i].  Then n times, n = the splice key's next entry (cycling): ${BYRNE}.`,
    {
      fields: [{ name: 'splices', label: 'Splice counts, dash-separated, cycling (each 1-9; random keys use 1-3)', type: 'text', placeholder: 'e.g. 1-3-2-2' }],
      random() { const n = randInt(3, 8); const s = []; for (let k = 0; k < n; k++) s.push(randInt(1, 3)); return { key: { splices: s }, values: { splices: s.join('-') } }; },
      parse(v) { return { splices: parseIntList(v.splices, 'Splice counts', 1, 9) }; },
      info: ['splices'], sample: { splices: '1-3-2-2' },
    });
  chaoVariant('chaocipher_keyed_rotation', 'Chaocipher: Keyed Rotation', { rot: (t, key) => key.rot[t % key.rot.length] },
    'before splicing, both disks turn an extra amount taken from a repeating keyword (A=0..Z=25).',
    `i = index of P in RIGHT;  C = LEFT[i].  Then with i' = i + keyword letter (cycling): LEFT rotates by i' (position 1 → 13), RIGHT by i'+1 (position 2 → 13).`,
    {
      fields: [{ name: 'rotWord', label: 'Rotation keyword (A=0..Z=25, cycling)', type: 'text', placeholder: 'e.g. KRYPTOS' }],
      random() { const w = pickDictionaryWord(4, 8); return { key: { rot: w.split('').map(letterNum), rotWord: w }, values: { rotWord: w } }; },
      parse(v) {
        const w = onlyLetters(v.rotWord);
        if (!w) throw new Error('Rotation keyword must not be empty.');
        return { rot: w.split('').map(letterNum), rotWord: w };
      },
      info: ['rotWord'], sample: { rotWord: 'KRYPTOS' },
    });
  chaoVariant('chaocipher_reading_offset', 'Chaocipher: Offset Reading Window', { readKey: true },
    'the ciphertext letter is read a fixed, keyed number of places (1-25) clockwise from the plaintext letter\'s position, not directly opposite it. Offset 0 is plain Chaocipher.',
    `i = index of P in RIGHT;  C = LEFT[i + offset].  Then ${BYRNE}.`,
    {
      fields: [{ name: 'read', label: 'Reading offset (0-25; 0 = plain Chaocipher)', type: 'number', min: 0, max: 25 }],
      random() { const read = randInt(1, 25); return { key: { read }, values: { read: String(read) } }; },
      parse(v) { return { read: parseIntIn(v.read, 'Reading offset', 0, 25) }; },
      info: ['read'], sample: { read: '5' },
    });
  chaoVariant('chaocipher_periodic_reset', 'Chaocipher: Periodic Reset', { reset: true },
    'both disks are reset to the key alphabets every N letters (random keys: N = 5-25).',
    `i = index of P in RIGHT;  C = LEFT[i].  Then ${BYRNE}; every N letters both disks go back to the key alphabets.`,
    {
      fields: [{ name: 'period', label: 'Reset period N (letters between resets, 1-1000)', type: 'number', min: 1, max: 1000 }],
      random() { const period = randInt(5, 25); return { key: { period }, values: { period: String(period) } }; },
      parse(v) { return { period: parseIntIn(v.period, 'Reset period', 1, 1000) }; },
      info: ['period'], sample: { period: '10' },
    });
  chaoVariant('chaocipher_mtf_wheels', 'Chaocipher: Move-to-Front Disks', { left: { mode: 'mtb' }, right: { mode: 'mtf' } },
    'instead of the splice, the used letter moves to the front of the right (plaintext) disk and to the back of the left (ciphertext) disk.',
    'i = index of P in RIGHT;  C = LEFT[i].  Then RIGHT[i] moves to the front of RIGHT and LEFT[i] to the back of LEFT.');

  // --- compositions with Chaocipher ------------------------------------------
  const plainChao = chaoMachine({});
  const doubleChao = chaoMachine({ reps: () => 2 });
  function alphabetFields(suffix, which) {
    return [
      { name: 'leftAlphabet' + suffix, label: `Left disk alphabet${which} (ciphertext), 26 letters`, type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
      { name: 'rightAlphabet' + suffix, label: `Right disk alphabet${which} (plaintext), 26 letters`, type: 'text', placeholder: 'e.g. SGLBIZHJMFTRXAVKNQPDWYCUOE' },
    ];
  }
  const KEYWORD_FIELD = { name: 'keyword', label: 'Vigenère keyword', type: 'text', placeholder: 'e.g. PALIMPSEST' };
  function parseKeyword(raw) {
    const w = onlyLetters(raw);
    if (!w) throw new Error('Vigenère keyword must not be empty.');
    return w;
  }
  function chaoKeyValues(extraKey, extraValues) {
    const left = randomAlphabet(), right = randomAlphabet();
    return { key: Object.assign({ left, right }, extraKey), values: Object.assign({ leftAlphabet: left, rightAlphabet: right }, extraValues) };
  }
  const shiftLetter = (ch, n) => numLetter(letterNum(ch) + n);

  // Two independently keyed Byrne machines in series.
  function cascade(text, key, decrypt, trace) {
    const s1 = plainChao.start(key.k1, trace ? trace.machines[0].steps : null);
    const s2 = plainChao.start(key.k2, trace ? trace.machines[1].steps : null);
    let out = '';
    for (const ch of text) {
      if (!decrypt) {
        const mid = s1.step(ch, false);
        const c = s2.step(mid, false);
        out += c;
        if (trace) {
          const a = trace.machines[0].steps[trace.machines[0].steps.length - 1];
          const b = trace.machines[1].steps[trace.machines[1].steps.length - 1];
          trace.steps.push({ ptChar: ch, ctChar: c, mid, lines: chaoStepLines(a, 'Machine 1').concat([`Machine 1's output '${mid}' goes into machine 2.`], chaoStepLines(b, 'Machine 2')) });
        }
      } else {
        out += s1.step(s2.step(ch, true), true);
      }
    }
    return out;
  }
  register({
    id: 'chaocipher_cascade', label: 'Chaocipher: Two Machines in Series', group: 'chaocipher', vizKind: 'chao',
    hint: 'Two Chaocipher machines with independent keys, the first one\'s ciphertext fed letter by letter into the second (a product of two Byrne machines).',
    formula: 'M = Chaocipher₁(P);  C = Chaocipher₂(M).  Each machine: i = index of its input in RIGHT, output LEFT[i]; then LEFT rotates by i (1 → 13), RIGHT by i+1 (2 → 13).',
    fields: alphabetFields('1', ' 1').concat(alphabetFields('2', ' 2')),
    randomKey() {
      const a = randomAlphabet(), b = randomAlphabet(), c = randomAlphabet(), d = randomAlphabet();
      return { key: { k1: { left: a, right: b }, k2: { left: c, right: d } }, values: { leftAlphabet1: a, rightAlphabet1: b, leftAlphabet2: c, rightAlphabet2: d } };
    },
    keyFromValues(v) {
      return {
        k1: { left: parseAlphabet(v.leftAlphabet1, 'Left disk alphabet 1'), right: parseAlphabet(v.rightAlphabet1, 'Right disk alphabet 1') },
        k2: { left: parseAlphabet(v.leftAlphabet2, 'Left disk alphabet 2'), right: parseAlphabet(v.rightAlphabet2, 'Right disk alphabet 2') },
      };
    },
    keyInfo(key) { return `left1=${key.k1.left} right1=${key.k1.right} left2=${key.k2.left} right2=${key.k2.right}`; },
    encrypt(pt, key) { return cascade(pt, key, false, null); },
    decrypt(ct, key) { return cascade(ct, key, true, null); },
    trace(pt, key) {
      const tr = { machines: [{ label: 'Machine 1', steps: [] }, { label: 'Machine 2', steps: [] }], steps: [] };
      cascade(pt, key, false, tr);
      return tr;
    },
    sample: { values: { leftAlphabet1: SAMPLE_LEFT, rightAlphabet1: SAMPLE_RIGHT, leftAlphabet2: SAMPLE_LEFT2, rightAlphabet2: SAMPLE_RIGHT2 } },
  });

  // Vigenere before or after Double Splice. `order`: 'pre' | 'post'.
  // key.at_letter (optional, from 0; Vigenere Then Double Splice only): the
  // disks are the machine's state just before that letter, not at letter 0.
  // This is the form of the partial keys the kryptos-classifier known-
  // plaintext attack reports ("at_letter": t0) when its search cannot reach
  // back to letter 0. The machine runs from that letter on, the keyword stays
  // in step with the absolute letter position (letter t uses keyword letter
  // t mod length), and the letters before it come out as '?'.
  function vigChao(order) {
    return function (text, key, decrypt, trace) {
      const t0 = key.at_letter || 0;
      if (t0 && t0 >= text.length) throw new Error(`Start letter ${t0} is past the end of the ${text.length}-letter message (letters are counted from 0).`);
      const s = doubleChao.start(key, trace ? trace.machines[0].steps : null);
      const w = key.keyword;
      let out = '';
      for (let t = 0; t < text.length; t++) {
        const kch = w[t % w.length], kn = letterNum(kch);
        if (t < t0) {
          out += '?';
          if (trace) {
            // Placeholder records keep the trace indexed by letter position;
            // they show the key's disks (the state at letter t0) unmoved.
            const left = key.left.split(''), right = key.right.split('');
            trace.machines[0].steps.push({ t, left, right, i: -1, readIdx: -1, reps: 0, ii: -1, reset: false, inChar: '?', outChar: '?', ops: [], moved: { LEFT: [], RIGHT: [] }, leftAfter: left, rightAfter: right });
            trace.steps.push({ ptChar: text[t], ctChar: '?', keywordPos: t % w.length, lines: [`Letter ${t} comes before the key's start letter ${t0}: the key's disks describe the machine only from letter ${t0} on, so this letter is not processed ('?').`] });
          }
          continue;
        }
        let res;
        if (order === 'pre') res = decrypt ? shiftLetter(s.step(text[t], true), -kn) : s.step(shiftLetter(text[t], kn), false);
        else res = decrypt ? s.step(shiftLetter(text[t], -kn), true) : shiftLetter(s.step(text[t], false), kn);
        out += res;
        if (trace) {
          const st = trace.machines[0].steps[t];
          const vig = order === 'pre'
            ? `Vigenère: P='${text[t]}' + K='${kch}' (${kn}) = '${st.inChar}'.`
            : `Vigenère: '${st.outChar}' + K='${kch}' (${kn}) = C='${res}'.`;
          const lines = chaoStepLines(st, 'Double Splice');
          trace.steps.push({ ptChar: text[t], ctChar: res, keywordPos: t % w.length, lines: order === 'pre' ? [vig].concat(lines) : lines.concat([vig]) });
        }
      }
      return out;
    };
  }
  const AT_LETTER_FIELD = { name: 'atLetter', label: 'Start letter, from 0 (optional; the attack\'s "at_letter"): the disks are the machine just before this letter', type: 'number', min: 0, placeholder: 'blank = 0 (normal use)' };
  // Blank or 0 means no start letter, so random keys (and the CSVs) are unchanged.
  function parseAtLetter(raw) {
    if (String(raw == null ? '' : raw).trim() === '') return {};
    const t0 = parseIntIn(raw, 'Start letter', 0, 1000000);
    return t0 ? { at_letter: t0 } : {};
  }
  [['pre', 'chaocipher_vigenere_pre', 'Chaocipher: Vigenere Then Double Splice',
    'The plaintext is first Vigenère-enciphered with a keyword, then put through Double Splice Chaocipher. Keyword A is exactly Double Splice. ' +
    'Optional start letter (the known-plaintext attack\'s "at_letter"): the two disk alphabets are then the machine\'s state just before that letter (counted from 0) instead of at the first letter. ' +
    'The machine runs from there, the keyword stays in step with the letter\'s position in the whole message, and the letters before it come out as ?.',
    'V = P + K (Vigenère, keyword cycling);  C = Double Splice(V).', true],
  ['post', 'chaocipher_vigenere_post', 'Chaocipher: Double Splice Then Vigenere',
    'Double Splice Chaocipher\'s output is then Vigenère-enciphered with a keyword. Keyword A is exactly Double Splice.',
    'M = Double Splice(P);  C = M + K (Vigenère, keyword cycling).', false],
  ].forEach(([order, id, label, hint, formula, startLetter]) => {
    const fn = vigChao(order);
    register({
      id, label, group: 'chaocipher', vizKind: 'chao', hint, formula,
      fields: [LEFT_FIELD, RIGHT_FIELD, KEYWORD_FIELD].concat(startLetter ? [AT_LETTER_FIELD] : []),
      randomKey() { const kw = pickDictionaryWord(4, 10); return chaoKeyValues({ keyword: kw }, { keyword: kw }); },
      keyFromValues(v) { return Object.assign(chaoBaseKey(v), { keyword: parseKeyword(v.keyword) }, startLetter ? parseAtLetter(v.atLetter) : {}); },
      keyInfo(key) { return chaoInfo(key, key.at_letter ? ['keyword', 'at_letter'] : ['keyword']); },
      encrypt(pt, key) { return fn(pt, key, false, null); },
      decrypt(ct, key) { return fn(ct, key, true, null); },
      trace(pt, key) {
        const tr = { machines: [{ label: 'Double Splice', steps: [] }], steps: [], keyword: key.keyword };
        fn(pt, key, false, tr);
        return tr;
      },
      sample: { values: { leftAlphabet: SAMPLE_LEFT, rightAlphabet: SAMPLE_RIGHT, keyword: 'PALIMPSEST' } },
    });
  });

  // Double Splice output shifted by the letter position (+0, +1, +2, ...).
  function progressive(text, key, decrypt, trace) {
    const s = doubleChao.start(key, trace ? trace.machines[0].steps : null);
    let out = '';
    for (let t = 0; t < text.length; t++) {
      const res = decrypt ? s.step(shiftLetter(text[t], -t), true) : shiftLetter(s.step(text[t], false), t);
      out += res;
      if (trace) {
        const st = trace.machines[0].steps[t];
        trace.steps.push({ ptChar: text[t], ctChar: res, lines: chaoStepLines(st, 'Double Splice').concat([`Position shift: '${st.outChar}' + ${t} (letter position, from 0) = C='${res}'.`]) });
      }
    }
    return out;
  }
  register({
    id: 'chaocipher_progressive_post', label: 'Chaocipher: Double Splice Plus Position', group: 'chaocipher', vizKind: 'chao',
    hint: 'Double Splice Chaocipher\'s output is then shifted by the letter\'s position in the message (+0, +1, +2, ...): a progressive Caesar on top.',
    formula: 'M = Double Splice(P);  C = M + t (mod 26), t = letter position from 0.',
    fields: [LEFT_FIELD, RIGHT_FIELD],
    randomKey() { return chaoKeyValues({}, {}); },
    keyFromValues(v) { return chaoBaseKey(v); },
    keyInfo(key) { return chaoInfo(key); },
    encrypt(pt, key) { return progressive(pt, key, false, null); },
    decrypt(ct, key) { return progressive(ct, key, true, null); },
    trace(pt, key) {
      const tr = { machines: [{ label: 'Double Splice', steps: [] }], steps: [] };
      progressive(pt, key, false, tr);
      return tr;
    },
    sample: { values: { leftAlphabet: SAMPLE_LEFT, rightAlphabet: SAMPLE_RIGHT } },
  });

  // Output-feedback keystream: the machine enciphers its own previous output
  // (starting from a keyed seed letter); the plaintext is added to that
  // keystream like a Vigenere/Solitaire stream.
  function ofb(text, key, sign, trace) {
    const s = doubleChao.start(key, trace ? trace.machines[0].steps : null);
    let x = key.seed, out = '';
    for (let t = 0; t < text.length; t++) {
      const prev = x;
      x = s.step(x, false);
      const res = shiftLetter(text[t], sign * letterNum(x));
      out += res;
      if (trace) {
        const st = trace.machines[0].steps[t];
        trace.steps.push({
          ptChar: text[t], ctChar: res,
          lines: [`Machine input: ${t === 0 ? `the seed '${prev}'` : `the previous keystream letter '${prev}'`}.`]
            .concat(chaoStepLines(st, 'Double Splice'), [`Keystream K='${x}' (${letterNum(x)}):  C = P + K = '${text[t]}' + ${letterNum(x)} = '${res}'.`]),
        });
      }
    }
    return out;
  }
  register({
    id: 'chaocipher_ofb_keystream', label: 'Chaocipher: Output-Feedback Keystream', group: 'chaocipher', vizKind: 'chao',
    hint: 'Double Splice Chaocipher used as a keystream generator in output-feedback mode: starting from a keyed seed letter, the machine enciphers its own previous output, and each output letter is added to the plaintext like a Vigenère key (C = P + K). The plaintext never touches the disks.',
    formula: 'K(t) = Double Splice(K(t−1)), K(−1) = seed;  C = P + K (mod 26).',
    fields: [LEFT_FIELD, RIGHT_FIELD, { name: 'seed', label: 'Seed letter', type: 'text', placeholder: 'e.g. K' }],
    randomKey() { const seed = randChoice(ALPHABET.split('')); return chaoKeyValues({ seed }, { seed }); },
    keyFromValues(v) {
      const seed = onlyLetters(v.seed);
      if (seed.length !== 1) throw new Error('Seed must be a single letter A-Z.');
      return Object.assign(chaoBaseKey(v), { seed });
    },
    keyInfo(key) { return chaoInfo(key, ['seed']); },
    encrypt(pt, key) { return ofb(pt, key, +1, null); },
    decrypt(ct, key) { return ofb(ct, key, -1, null); },
    trace(pt, key) {
      const tr = { machines: [{ label: 'Double Splice', steps: [] }], steps: [] };
      ofb(pt, key, +1, tr);
      return tr;
    },
    sample: { values: { leftAlphabet: SAMPLE_LEFT, rightAlphabet: SAMPLE_RIGHT, seed: 'K' } },
  });

  // ===========================================================================
  // Related published schemes
  // ===========================================================================
  // --- RC4 on a 26-letter permutation ("pocket RC4") ------------------------
  // RC4's key schedule (four passes over the state instead of one, to mix a
  // 26-element state well from a short passphrase) and its output rule.
  function rc4Ksa(pass) {
    const S = [];
    for (let i = 0; i < 26; i++) S.push(i);
    let j = 0;
    for (let i = 0; i < 26 * 4; i++) {
      const a = i % 26;
      j = (j + S[a] + letterNum(pass[i % pass.length])) % 26;
      const tmp = S[a]; S[a] = S[j]; S[j] = tmp;
    }
    return S;
  }
  function rc4(text, key, sign, trace) {
    const S = rc4Ksa(key.passphrase);
    if (trace) trace.initialS = S.slice();
    let i = 0, j = 0, out = '';
    for (const ch of text) {
      i = (i + 1) % 26;
      j = (j + S[i]) % 26;
      const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
      const t = (S[i] + S[j]) % 26;
      const k = S[t];
      const res = numLetter(letterNum(ch) + sign * k);
      out += res;
      if (trace) trace.steps.push({ ptChar: ch, ctChar: res, i, j, t, k, S: S.slice() });
    }
    return out;
  }
  register({
    id: 'rc4_26', label: 'RC4 on 26 Letters', group: 'related', vizKind: 'rc4',
    hint: 'RC4\'s key schedule and output generator run on a 26-letter permutation instead of 256 bytes - a hand-sized "pocket RC4". The key schedule makes four passes over the state (instead of RC4\'s one) so a short passphrase still mixes it well. Each output value 0-25 is added to the plaintext: C = P + K.',
    formula: 'i = i + 1;  j = j + S[i];  swap S[i], S[j];  K = S[(S[i] + S[j]) mod 26];  C = P + K (all mod 26).',
    fields: [{ name: 'passphrase', label: 'Passphrase (keys the state)', type: 'text', placeholder: 'e.g. a shared secret phrase' }],
    randomKey() { const p = randomPassphrase(); return { key: { passphrase: p }, values: { passphrase: p } }; },
    keyFromValues(v) { return { passphrase: parsePassphrase(v.passphrase) }; },
    keyInfo(key) { return `passphrase=${key.passphrase}`; },
    encrypt(pt, key) { return rc4(pt, key, +1, null); },
    decrypt(ct, key) { return rc4(ct, key, -1, null); },
    trace(pt, key) { const tr = { steps: [] }; rc4(pt, key, +1, tr); return tr; },
    sample: { values: { passphrase: 'PALIMPSESTABSCISSA' } },
  });

  // --- Spritz on 26 letters (Rivest & Schuldt 2014), RC4-style key load ----
  const SPRITZ_W = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
  function spritz(text, key, sign, trace) {
    const N = 26;
    const S = rc4Ksa(key.passphrase);
    if (trace) trace.initialS = S.slice();
    let i = 0, j = 0, k = 0, z = 0;
    const w = key.w;
    let out = '';
    for (const ch of text) {
      i = (i + w) % N;
      j = (k + S[(j + S[i]) % N]) % N;
      k = (i + k + S[j]) % N;
      const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
      const a = (z + k) % N, b = (i + S[a]) % N, c = (j + S[b]) % N;
      const zPrev = z;
      z = S[c];
      const res = numLetter(letterNum(ch) + sign * z);
      out += res;
      if (trace) trace.steps.push({ ptChar: ch, ctChar: res, i, j, k, zPrev, a, b, c, z, S: S.slice() });
    }
    return out;
  }
  register({
    id: 'spritz_26', label: 'Spritz on 26 Letters', group: 'related', vizKind: 'spritz',
    hint: 'Spritz (Rivest & Schuldt, 2014), the sponge-like successor to RC4, with its update and output rules run on a 26-letter state; the state is keyed by the RC4-style schedule of "RC4 on 26 Letters" rather than Spritz\'s absorb/shuffle. The step w must be coprime to 26 (odd, not 13). C = P + z.',
    formula: 'i = i + w;  j = k + S[j + S[i]];  k = i + k + S[j];  swap S[i], S[j];  z = S[j + S[i + S[z + k]]];  C = P + z (all mod 26).',
    fields: [
      { name: 'passphrase', label: 'Passphrase (keys the state)', type: 'text', placeholder: 'e.g. a shared secret phrase' },
      { name: 'w', label: 'Step w (odd, 1-25, not 13)', type: 'number', min: 1, max: 25 },
    ],
    randomKey() {
      const p = randomPassphrase();
      const w = randChoice(SPRITZ_W);
      return { key: { passphrase: p, w }, values: { passphrase: p, w: String(w) } };
    },
    keyFromValues(v) {
      const w = parseIntIn(v.w, 'Step w', 1, 25);
      if (!SPRITZ_W.includes(w)) throw new Error('Step w must be coprime to 26: odd, and not 13.');
      return { passphrase: parsePassphrase(v.passphrase), w };
    },
    keyInfo(key) { return `passphrase=${key.passphrase} w=${key.w}`; },
    encrypt(pt, key) { return spritz(pt, key, +1, null); },
    decrypt(ct, key) { return spritz(ct, key, -1, null); },
    trace(pt, key) { const tr = { steps: [] }; spritz(pt, key, +1, tr); return tr; },
    sample: { values: { passphrase: 'PALIMPSESTABSCISSA', w: '3' } },
  });

  // --- ElsieFour (LC4, Alan Kaminsky 2017) ------------------------------------
  // 6x6 tile state over the 36 symbols #_23456789abcdefghijklmnopqrstuvwxyz
  // (written here in upper case), a marker, row/column rotations after every
  // letter. Plaintext letters are a subset of the alphabet; the ciphertext
  // uses all 36 symbols. Checked against the encryption example in
  // Kaminsky's paper (scripts/test_ciphers.js).
  const LC4_ALPHA = '#_23456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lc4Normalize = (raw) => String(raw || '').toUpperCase().replace(/[^A-Z2-9#_]/g, '');
  function lc4(text, key, decrypt, trace) {
    const S = key.state.split('').map((ch) => LC4_ALPHA.indexOf(ch));
    const g = [];
    for (let r = 0; r < 6; r++) g.push(S.slice(6 * r, 6 * r + 6));
    let mi = 0, mj = 0;
    const snap = () => g.map((row) => row.map((v) => LC4_ALPHA[v]));
    function find(v) { for (let r = 0; r < 6; r++) for (let c = 0; c < 6; c++) if (g[r][c] === v) return [r, c]; return null; }
    function step(ch, dec, rec) {
      const v = LC4_ALPHA.indexOf(ch);
      const mv = g[mi][mj];
      const dx = mv % 6, dy = Math.floor(mv / 6);
      let r, c, x, y, pv, cv;
      if (rec) { rec.grid = snap(); rec.mi = mi; rec.mj = mj; rec.markerSym = LC4_ALPHA[mv]; rec.dx = dx; rec.dy = dy; }
      if (!dec) {
        [r, c] = find(v);
        x = (r + dy) % 6; y = (c + dx) % 6;
        pv = v; cv = g[x][y];
      } else {
        [x, y] = find(v);
        r = mod(x - dy, 6); c = mod(y - dx, 6);
        cv = v; pv = g[r][c];
      }
      if (rec) { rec.r = r; rec.c = c; rec.x = x; rec.y = y; }
      // right-rotate the plaintext's row
      g[r].unshift(g[r].pop());
      if (mi === r) mj = (mj + 1) % 6;
      if (x === r) y = (y + 1) % 6;
      // down-rotate the ciphertext's column
      const col = [];
      for (let q = 0; q < 6; q++) col.push(g[q][y]);
      col.unshift(col.pop());
      for (let q = 0; q < 6; q++) g[q][y] = col[q];
      if (mj === y) mi = (mi + 1) % 6;
      // move the marker by the ciphertext symbol's value
      mi = (mi + Math.floor(cv / 6)) % 6;
      mj = (mj + (cv % 6)) % 6;
      if (rec) { rec.colY = y; rec.cv = cv; rec.gridAfter = snap(); rec.miAfter = mi; rec.mjAfter = mj; }
      return LC4_ALPHA[dec ? pv : cv];
    }
    // the nonce is enciphered first and the output discarded (Kaminsky's
    // message protocol; it masks LC4's initial-position biases)
    for (const ch of key.nonce || '') step(ch, false, null);
    if (trace) { trace.initialGrid = snap(); trace.initialMarker = [mi, mj]; }
    let out = '';
    for (const ch of text) {
      const rec = trace ? { ptChar: ch } : null;
      const res = step(ch, decrypt, rec);
      out += res;
      if (rec) { rec.ctChar = res; trace.steps.push(rec); }
    }
    return out;
  }
  function parseLc4State(raw) {
    const s = lc4Normalize(raw);
    if (s.length !== 36 || new Set(s).size !== 36) throw new Error('State must contain each of the 36 symbols # _ 2-9 A-Z exactly once.');
    return s;
  }
  register({
    id: 'lc4_elsiefour', label: 'ElsieFour (LC4)', group: 'related', vizKind: 'lc4',
    hint: 'Alan Kaminsky\'s ElsieFour (LC4, 2017): the key is a 6x6 arrangement of 36 symbols (# _ 2-9 A-Z). A marker picks a tile whose value says how far right and down to move from the plaintext symbol to the ciphertext symbol; then the plaintext\'s row rotates right, the ciphertext\'s column rotates down, and the marker moves by the ciphertext symbol\'s value. A nonce is enciphered first and its output thrown away. Plaintext here is A-Z (# _ and 2-9 are accepted too, e.g. _ for a space); ciphertext uses all 36 symbols.',
    formula: '(r, c) = position of P;  marker tile value m:  C = S[r + ⌊m/6⌋][c + m mod 6] (mod 6).  Then rotate row r right, column of C down, and move the marker by C: (⌊C/6⌋, C mod 6).',
    fields: [
      { name: 'state', label: 'Key: the 36 symbols # _ 2-9 A-Z in any order (row by row)', type: 'text', placeholder: 'e.g. XV7YDQ#OPAJ_39RZUT8B45WCSGEHMIKNF26L' },
      { name: 'nonce', label: 'Nonce (any symbols from the same set; may be empty)', type: 'text', placeholder: 'e.g. SOLWBF' },
    ],
    normalizeText: lc4Normalize,
    randomKey() {
      const state = shuffled(LC4_ALPHA.split('')).join('');
      let nonce = '';
      for (let k = 0; k < 6; k++) nonce += randChoice(LC4_ALPHA.split(''));
      return { key: { state, nonce }, values: { state, nonce } };
    },
    keyFromValues(v) { return { state: parseLc4State(v.state), nonce: lc4Normalize(v.nonce) }; },
    keyInfo(key) { return `state=${key.state} nonce=${key.nonce}`; },
    encrypt(pt, key) { return lc4(pt, key, false, null); },
    decrypt(ct, key) { return lc4(ct, key, true, null); },
    trace(pt, key) { const tr = { steps: [] }; lc4(pt, key, false, tr); return tr; },
    // The encryption example in Kaminsky's paper (Appendix A): this
    // key, nonce and message + signature give its exact ciphertext,
    // I2ZQPILR2YQGPTLTRZX2_9FZLMBO3Y8_9PYSSX8NF2.
    sample: { values: { state: 'XV7YDQ#OPAJ_39RZUT8B45WCSGEHMIKNF26L', nonce: 'SOLWBF' }, pt: 'IM_ABOUT_TO_PUT_THE_HAMMER_DOWN#RUBBERDUCK' },
  });

  // --- Kryha-style irregular stepping disk -----------------------------------
  // A keyed plaintext alphabet against a mixed ciphertext disk that turns,
  // after every letter, by the next amount on a stepping wheel of 10-20
  // sectors (1-7 steps each), as in the Kryha "Standard" machine.
  function kryha(text, key, decrypt, trace) {
    let r = key.start, out = '';
    for (let t = 0; t < text.length; t++) {
      let res;
      if (!decrypt) res = key.inner[mod(key.outer.indexOf(text[t]) + r, 26)];
      else res = key.outer[mod(key.inner.indexOf(text[t]) - r, 26)];
      out += res;
      if (trace) {
        const j = key.outer.indexOf(text[t]);
        trace.steps.push({ ptChar: text[t], ctChar: res, r: mod(r, 26), j, idx: mod(j + r, 26), stepIdx: t % key.steps.length, step: key.steps[t % key.steps.length] });
      }
      r += key.steps[t % key.steps.length];
    }
    return out;
  }
  register({
    id: 'kryha', label: 'Kryha Stepping Disk', group: 'related', vizKind: 'kryha',
    hint: 'A Kryha-style cipher machine (Alexander von Kryha, 1920s): a fixed outer ring with a keyed plaintext alphabet sits over a mixed cipher disk. After every letter the disk turns by the next amount on a stepping wheel whose sectors have irregular sizes (random keys: 10-20 sectors of 1-7 steps), as in the Kryha "Standard"; the step sequence repeats once the wheel has gone round.',
    formula: 'j = position of P in OUTER;  C = INNER[(j + r) mod 26];  then r = r + step (the stepping wheel\'s next sector, cycling).',
    fields: [
      { name: 'outer', label: 'Outer ring alphabet (plaintext), 26 letters', type: 'text', placeholder: 'e.g. KRYPTOSABCDEFGHIJLMNQUVWXZ' },
      { name: 'inner', label: 'Inner disk alphabet (ciphertext), 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
      { name: 'steps', label: 'Stepping wheel: steps per sector, dash-separated (1-25 each)', type: 'text', placeholder: 'e.g. 3-1-4-1-5-2-6-5-3-5' },
      { name: 'start', label: 'Starting disk offset (0-25)', type: 'number', min: 0, max: 25 },
    ],
    randomKey() {
      const outer = keyedAlphabet26(pickDictionaryWord(5, 10));
      const inner = randomAlphabet();
      const n = randInt(10, 20);
      const steps = [];
      for (let k = 0; k < n; k++) steps.push(randInt(1, 7));
      const start = randInt(0, 25);
      return { key: { outer, inner, steps, start }, values: { outer, inner, steps: steps.join('-'), start: String(start) } };
    },
    keyFromValues(v) {
      return {
        outer: parseAlphabet(v.outer, 'Outer ring alphabet'),
        inner: parseAlphabet(v.inner, 'Inner disk alphabet'),
        steps: parseIntList(v.steps, 'Stepping wheel', 1, 25),
        start: parseIntIn(v.start, 'Starting disk offset', 0, 25),
      };
    },
    keyInfo(key) { return `outer=${key.outer} inner=${key.inner} steps=${key.steps.join('-')} start=${key.start}`; },
    encrypt(pt, key) { return kryha(pt, key, false, null); },
    decrypt(ct, key) { return kryha(ct, key, true, null); },
    trace(pt, key) { const tr = { steps: [] }; kryha(pt, key, false, tr); return tr; },
    sample: { values: { outer: keyedAlphabet26('KRYPTOS'), inner: SAMPLE_LEFT, steps: '3-1-4-1-5-2-6-5-3-5-2-7', start: '0' } },
  });

  // --- single stepping rotor (Hebern) -----------------------------------------
  function singleRotor(text, key, decrypt, trace) {
    let out = '';
    for (let t = 0; t < text.length; t++) {
      const s = key.start + t;
      let res;
      if (!decrypt) res = numLetter(letterNum(key.wiring[mod(letterNum(text[t]) + s, 26)]) - s);
      else res = numLetter(key.wiring.indexOf(numLetter(letterNum(text[t]) + s)) - s);
      out += res;
      if (trace) {
        const a = mod(letterNum(text[t]) + s, 26);
        trace.steps.push({ ptChar: text[t], ctChar: res, s: mod(s, 26), a, w: key.wiring[a] });
      }
    }
    return out;
  }
  register({
    id: 'single_rotor', label: 'Single Stepping Rotor (Hebern)', group: 'related', vizKind: 'rotor',
    hint: 'One wired rotor that steps once per letter, as in Edward Hebern\'s single-rotor machine: the letter enters the rotor at a contact offset by the rotor\'s current position s, passes through the wiring W, and exits offset back by s. The substitution changes every letter but repeats after 26 letters.',
    formula: 'C = W[(P + s) mod 26] − s  (mod 26),  s = start + letter position.',
    fields: [
      { name: 'wiring', label: 'Rotor wiring, 26 letters (A maps to the first)', type: 'text', placeholder: 'e.g. EKMFLGDQVZNTOWYHXUSPAIBRCJ' },
      { name: 'start', label: 'Starting rotor position (0-25)', type: 'number', min: 0, max: 25 },
    ],
    randomKey() { const wiring = randomAlphabet(); const start = randInt(0, 25); return { key: { wiring, start }, values: { wiring, start: String(start) } }; },
    keyFromValues(v) { return { wiring: parseAlphabet(v.wiring, 'Rotor wiring'), start: parseIntIn(v.start, 'Starting rotor position', 0, 25) }; },
    keyInfo(key) { return `wiring=${key.wiring} start=${key.start}`; },
    encrypt(pt, key) { return singleRotor(pt, key, false, null); },
    decrypt(ct, key) { return singleRotor(ct, key, true, null); },
    trace(pt, key) { const tr = { steps: [] }; singleRotor(pt, key, false, tr); return tr; },
    // Enigma rotor I's wiring, for a familiar sample.
    sample: { values: { wiring: 'EKMFLGDQVZNTOWYHXUSPAIBRCJ', start: '0' } },
  });

  // Exported for scripts/test_ciphers.js (the generic machines, to check
  // them against Solitaire / Chaocipher / Double Splice) and the visualizer.
  L.variantMachines = { solMachine, chaoMachine, LC4_ALPHA, variantCardLabel };
})(typeof window !== 'undefined' ? window : globalThis);
