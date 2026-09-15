// ============================================================================
// Cipher library: classical pen-and-paper cipher implementations.
//
// Every cipher descriptor exposes the same shape so the UI and the generator
// can treat them uniformly:
//   id            short machine id ("vigenere", "quagmire3", ...)
//   label         display name, also used as the CSV "cipher type label"
//   fields        input field descriptors for the manual encrypt/decrypt UI
//   randomKey(opts)  -> { key, values }  (opts = {ptLength})
//                    key    = internal key object used by encrypt/decrypt
//                    values = {fieldName: string} matching `fields`, so the
//                             UI can populate the manual-mode form with it
//   keyFromValues(values) -> key object (throws Error with a readable message
//                             on invalid input)
//   keyInfo(key)  -> compact human-readable string for the CSV / results table
//   encrypt(ptLettersOnly, key) -> ciphertext string
//   decrypt(ctLettersOnly, key) -> plaintext string
// ============================================================================

(function (global) {
  'use strict';

  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

  // ---------------------------------------------------------------------
  // small numeric / string helpers
  // ---------------------------------------------------------------------
  function mod(n, m) { return ((n % m) + m) % m; }
  function letterNum(ch) { return ch.charCodeAt(0) - 65; }
  function numLetter(n) { return String.fromCharCode(65 + mod(n, 26)); }
  function onlyLetters(s) { return (s || '').toUpperCase().replace(/[^A-Z]/g, ''); }

  function randInt(minInclusive, maxInclusive) {
    return Math.floor(Math.random() * (maxInclusive - minInclusive + 1)) + minInclusive;
  }
  function randChoice(arr) { return arr[randInt(0, arr.length - 1)]; }

  function shuffled(arr, rng) {
    rng = rng || Math.random;
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = a[i]; a[i] = a[j]; a[j] = tmp;
    }
    return a;
  }

  // seedable PRNG (mulberry32) - only used where a keyword must deterministically
  // regenerate a larger structure (homophonic code tables).
  function mulberry32(seed) {
    let s = seed >>> 0;
    return function () {
      s |= 0; s = (s + 0x6D2B79F5) | 0;
      let t = Math.imul(s ^ (s >>> 15), 1 | s);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function seedFromString(str) {
    let h = 0;
    for (let i = 0; i < str.length; i++) h = (Math.imul(31, h) + str.charCodeAt(i)) | 0;
    return h;
  }

  // Build a 26-letter mixed alphabet from a keyword: unique letters of the
  // keyword (in order of first appearance) followed by the remaining letters
  // of the alphabet in A-Z order. Standard "keyed alphabet" construction used
  // by simple substitution, Quagmire I-IV, columnar-style keys, etc.
  function keyedAlphabet26(keyword) {
    const seen = new Set();
    const out = [];
    for (const ch of onlyLetters(keyword)) {
      if (!seen.has(ch)) { seen.add(ch); out.push(ch); }
    }
    for (const ch of ALPHABET) {
      if (!seen.has(ch)) { seen.add(ch); out.push(ch); }
    }
    return out.join('');
  }

  // Same idea but for an n-symbol alphabet drawn from an arbitrary symbol set
  // (used for the 5x5 / 6x6 Polybius-style squares).
  function keyedSymbolSequence(keyword, symbolSet) {
    const seen = new Set();
    const out = [];
    for (const ch of onlyLetters(keyword)) {
      if (symbolSet.includes(ch) && !seen.has(ch)) { seen.add(ch); out.push(ch); }
    }
    for (const ch of symbolSet) {
      if (!seen.has(ch)) { seen.add(ch); out.push(ch); }
    }
    return out;
  }

  function pickDictionaryWord(minLen, maxLen) {
    const words = global.CIPHERGEN_DICTIONARY_TOP80 || [];
    for (let tries = 0; tries < 300; tries++) {
      const w = randChoice(words);
      if (w.length >= minLen && w.length <= maxLen) return w;
    }
    const filtered = words.filter((w) => w.length >= minLen && w.length <= maxLen);
    return filtered.length ? randChoice(filtered) : randChoice(words);
  }

  function pickDistinctDictionaryWords(count, minLen, maxLen) {
    const out = [];
    let guard = 0;
    while (out.length < count && guard < 2000) {
      guard++;
      const w = pickDictionaryWord(minLen, maxLen);
      if (!out.includes(w)) out.push(w);
    }
    while (out.length < count) out.push(pickDictionaryWord(minLen, maxLen));
    return out;
  }

  // Column order (1-based rank, ties broken left-to-right) implied by a
  // transposition keyword. Shared by columnar / double-columnar / Myszkowski.
  function keywordColumnRanks(keyword) {
    const letters = onlyLetters(keyword).split('');
    const withIdx = letters.map((ch, i) => ({ ch, i }));
    const sorted = withIdx.slice().sort((a, b) => (a.ch < b.ch ? -1 : a.ch > b.ch ? 1 : a.i - b.i));
    const rank = new Array(letters.length);
    sorted.forEach((item, r) => { rank[item.i] = r; });
    return rank; // rank[col] = 0-based read order for distinct-letter keywords
  }

  function validateLength(s, name) {
    if (!s || s.length === 0) throw new Error(`${name} must not be empty.`);
  }

  // ===========================================================================
  // Registry
  // ===========================================================================
  const CIPHERS = {};
  function register(def) { CIPHERS[def.id] = def; }

  // ---------------------------------------------------------------------
  // Simple substitution
  // ---------------------------------------------------------------------
  register({
    id: 'simple_substitution',
    label: 'Simple Substitution',
    fields: [
      { name: 'cipherAlphabet', label: 'Cipher alphabet (26 letters, A=first)', type: 'text', placeholder: 'e.g. QWERTYUIOPASDFGHJKLZXCVBNM' },
    ],
    randomKey() {
      const cipherAlphabet = shuffled(ALPHABET.split('')).join('');
      return { key: { cipherAlphabet }, values: { cipherAlphabet } };
    },
    keyFromValues(values) {
      const ca = onlyLetters(values.cipherAlphabet);
      if (ca.length !== 26 || new Set(ca).size !== 26) {
        throw new Error('Cipher alphabet must contain exactly the 26 letters A-Z, each once.');
      }
      return { cipherAlphabet: ca };
    },
    keyInfo(key) { return `cipher alphabet=${key.cipherAlphabet}`; },
    encrypt(pt, key) {
      return pt.split('').map((ch) => key.cipherAlphabet[letterNum(ch)]).join('');
    },
    decrypt(ct, key) {
      const inv = new Array(26);
      for (let i = 0; i < 26; i++) inv[letterNum(key.cipherAlphabet[i])] = numLetter(i);
      return ct.split('').map((ch) => inv[letterNum(ch)]).join('');
    },
  });

  // ---------------------------------------------------------------------
  // Homophonic substitution (100 two-digit codes 00-99, allocated to letters
  // proportional to typical English letter frequency, shuffled by a keyword).
  // ---------------------------------------------------------------------
  const ENGLISH_FREQ = { E: 12.7, T: 9.1, A: 8.2, O: 7.5, I: 7.0, N: 6.7, S: 6.3, H: 6.1, R: 6.0, D: 4.3, L: 4.0, C: 2.8, U: 2.8, M: 2.4, W: 2.4, F: 2.2, G: 2.0, Y: 2.0, P: 1.9, B: 1.5, V: 1.0, K: 0.8, J: 0.15, X: 0.15, Q: 0.10, Z: 0.07 };

  function buildHomophoneTables(keyword) {
    const rng = mulberry32(seedFromString('HOMO:' + onlyLetters(keyword)));
    // allocate 100 codes across letters proportional to frequency, min 1 each
    const totalFreq = Object.values(ENGLISH_FREQ).reduce((a, b) => a + b, 0);
    const counts = {};
    let allocated = 0;
    for (const ch of ALPHABET) {
      const c = Math.max(1, Math.round((ENGLISH_FREQ[ch] / totalFreq) * 100));
      counts[ch] = c;
      allocated += c;
    }
    // adjust to sum exactly to 100 by tweaking the most frequent letter
    let diff = 100 - allocated;
    const order = ALPHABET.split('').sort((a, b) => ENGLISH_FREQ[b] - ENGLISH_FREQ[a]);
    let oi = 0;
    while (diff !== 0) {
      const ch = order[oi % order.length];
      if (diff > 0) { counts[ch]++; diff--; } else if (counts[ch] > 1) { counts[ch]--; diff++; }
      oi++;
    }
    const codes = shuffled(Array.from({ length: 100 }, (_, i) => i), rng);
    const letterToCodes = {};
    const codeToLetter = {};
    let p = 0;
    for (const ch of ALPHABET) {
      const n = counts[ch];
      letterToCodes[ch] = codes.slice(p, p + n);
      codes.slice(p, p + n).forEach((c) => { codeToLetter[c] = ch; });
      p += n;
    }
    return { letterToCodes, codeToLetter };
  }

  register({
    id: 'homophonic_substitution',
    label: 'Homophonic Substitution',
    fields: [
      { name: 'keyword', label: 'Keyword (seeds the code assignment)', type: 'text', placeholder: 'e.g. SHADOW' },
    ],
    randomKey() {
      const keyword = pickDictionaryWord(5, 9);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      validateLength(onlyLetters(values.keyword), 'Keyword');
      return { keyword: onlyLetters(values.keyword) };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    encrypt(pt, key) {
      const { letterToCodes } = buildHomophoneTables(key.keyword);
      return pt.split('').map((ch) => {
        const opts = letterToCodes[ch];
        const code = opts[randInt(0, opts.length - 1)];
        return String(code).padStart(2, '0');
      }).join('');
    },
    decrypt(ct, key) {
      const { codeToLetter } = buildHomophoneTables(key.keyword);
      const digits = ct.replace(/[^0-9]/g, '');
      let out = '';
      for (let i = 0; i + 1 < digits.length + 1 && i < digits.length; i += 2) {
        const code = parseInt(digits.substr(i, 2), 10);
        out += codeToLetter[code] || '?';
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Chaocipher (John F. Byrne). Two 26-letter "disks" - a left (ciphertext)
  // and right (plaintext) alphabet - that dynamically permute after every
  // single letter, so the effective substitution never repeats. Algorithm
  // verified letter-for-letter against a dcode.gr-generated test vector (see
  // scripts/test_ciphers.js): to encipher, find the plaintext letter's index
  // i in RIGHT, output LEFT[i], then permute both disks:
  //   LEFT:  rotate so index i is at position 0, remove position 1, reinsert
  //          it at position 13.
  //   RIGHT: rotate so index i+1 is at position 0 (one extra step vs LEFT -
  //          this asymmetry is what makes the cipher self-decrypting),
  //          remove position 2, reinsert it at position 13.
  // Deciphering is the mirror image: find the ciphertext letter's index in
  // LEFT, output RIGHT[i], then apply the identical permutation using that i.
  // ---------------------------------------------------------------------
  function chaoRotate(arr, k) {
    const n = arr.length;
    k = mod(k, n);
    return arr.slice(k).concat(arr.slice(0, k));
  }
  function chaoRemoveInsert(arr, removePos, insertPos) {
    const a = arr.slice();
    const letter = a.splice(removePos, 1)[0];
    a.splice(insertPos, 0, letter);
    return a;
  }
  // Advance both disks one step, given the index `i` used for this letter.
  // Returns [newLeft, newRight]. Shared by encrypt, decrypt, and the
  // visualizer (via CipherLib) so the disk animation can never drift from
  // what encrypt()/decrypt() actually do.
  function chaoStep(left, right, i) {
    const leftR = chaoRotate(left, i);
    const rightR = chaoRotate(right, i + 1);
    return [chaoRemoveInsert(leftR, 1, 13), chaoRemoveInsert(rightR, 2, 13)];
  }

  register({
    id: 'chaocipher',
    label: 'Chaocipher',
    fields: [
      { name: 'leftAlphabet', label: 'Left disk alphabet (ciphertext), 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
      { name: 'rightAlphabet', label: 'Right disk alphabet (plaintext), 26 letters', type: 'text', placeholder: 'e.g. SGLBIZHJMFTRXAVKNQPDWYCUOE' },
    ],
    randomKey() {
      const leftAlphabet = shuffled(ALPHABET.split('')).join('');
      const rightAlphabet = shuffled(ALPHABET.split('')).join('');
      return { key: { leftAlphabet, rightAlphabet }, values: { leftAlphabet, rightAlphabet } };
    },
    keyFromValues(values) {
      const left = onlyLetters(values.leftAlphabet);
      const right = onlyLetters(values.rightAlphabet);
      if (left.length !== 26 || new Set(left).size !== 26) throw new Error('Left disk alphabet must contain exactly the 26 letters A-Z, each once.');
      if (right.length !== 26 || new Set(right).size !== 26) throw new Error('Right disk alphabet must contain exactly the 26 letters A-Z, each once.');
      return { leftAlphabet: left, rightAlphabet: right };
    },
    keyInfo(key) { return `left=${key.leftAlphabet} right=${key.rightAlphabet}`; },
    encrypt(pt, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of pt) {
        const i = right.indexOf(ch);
        out += left[i];
        [left, right] = chaoStep(left, right, i);
      }
      return out;
    },
    decrypt(ct, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of ct) {
        const i = left.indexOf(ch);
        out += right[i];
        [left, right] = chaoStep(left, right, i);
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Chaocipher variants.
  //
  // These are not Chaocipher itself - they're small, independently-plausible
  // mechanical tweaks a cryptographer could stumble onto without ever having
  // heard of Byrne's system, while keeping its one truly distinctive habit:
  // a mixed alphabet that is locally spliced (one letter pulled out and
  // reinserted a fixed distance away, not globally reshuffled or merely
  // rotated) immediately after every single letter, so the effective
  // substitution keeps drifting and never repeats. That habit is what gives
  // real Chaocipher ciphertext its particular statistical fingerprint
  // (dynamic, high-diffusion, but not fractionating - still one ciphertext
  // letter per plaintext letter); these variants are meant to reproduce that
  // same family resemblance from a different, unrelated-looking mechanism,
  // as plausible "false positives" for anything that fingerprints on it.
  // All four share chaoRotate/chaoRemoveInsert above; only the wiring
  // differs from Byrne's original (single wheel instead of two; both wheels
  // treated identically; a configurable splice point instead of the fixed
  // nadir; or the two wheels feeding each other's splice instead of each
  // tending its own).
  // ---------------------------------------------------------------------

  // --- Chaocipher: Single Wheel --------------------------------------------
  // The two-disk machine simplified to the one-disk machine a tinkerer would
  // reach for first: a single mixed alphabet with two reading windows fixed
  // on opposite sides of the rim (13 letters apart, i.e. antipodal - the
  // plaintext letter is read under one window, the ciphertext letter under
  // the other). Because 13+13 = 26, "opposite" is its own inverse, so the
  // same single lookup rule works for both enciphering and deciphering.
  // After every letter, the wheel gets the same local splice real
  // Chaocipher's disks get (rotate the ciphertext letter's position to the
  // zenith, pull out its neighbor, reinsert it opposite) - one splice per
  // letter instead of two, but the same self-modifying-alphabet signature.
  register({
    id: 'chaocipher_single_wheel',
    label: 'Chaocipher: Single Wheel',
    fields: [
      { name: 'wheelAlphabet', label: 'Wheel alphabet, 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
    ],
    randomKey() {
      const wheelAlphabet = shuffled(ALPHABET.split('')).join('');
      return { key: { wheelAlphabet }, values: { wheelAlphabet } };
    },
    keyFromValues(values) {
      const wheelAlphabet = onlyLetters(values.wheelAlphabet);
      if (wheelAlphabet.length !== 26 || new Set(wheelAlphabet).size !== 26) throw new Error('Wheel alphabet must contain exactly the 26 letters A-Z, each once.');
      return { wheelAlphabet };
    },
    keyInfo(key) { return `wheel=${key.wheelAlphabet}`; },
    encrypt(pt, key) {
      let wheel = key.wheelAlphabet.split('');
      let out = '';
      for (const ch of pt) {
        const i = wheel.indexOf(ch);
        const j = mod(i + 13, 26);
        out += wheel[j];
        wheel = chaoRemoveInsert(chaoRotate(wheel, j), 1, 13);
      }
      return out;
    },
    decrypt(ct, key) {
      let wheel = key.wheelAlphabet.split('');
      let out = '';
      for (const ch of ct) {
        const j = wheel.indexOf(ch);
        const i = mod(j + 13, 26);
        out += wheel[i];
        wheel = chaoRemoveInsert(chaoRotate(wheel, j), 1, 13);
      }
      return out;
    },
  });

  // --- Chaocipher: Symmetric Wheels ----------------------------------------
  // Real Chaocipher's two-disk lookup (plaintext read off the right disk,
  // ciphertext directly above it on the left), but without Byrne's one
  // subtle asymmetry - the extra single-step rotation he gives the right
  // (plaintext) disk before it splices. A cryptographer building this from
  // first principles, wanting the two disks to behave alike "for symmetry",
  // would very plausibly treat them identically: rotate the just-used
  // letter to the zenith and splice, on both disks, using the exact same
  // rule. (Byrne's extra step turns out to matter for how the system's
  // internal state evolves - dropping it is a small change with no obvious
  // reason, from outside the system, to expect it changes anything.)
  register({
    id: 'chaocipher_symmetric',
    label: 'Chaocipher: Symmetric Wheels',
    fields: [
      { name: 'leftAlphabet', label: 'Left disk alphabet (ciphertext), 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
      { name: 'rightAlphabet', label: 'Right disk alphabet (plaintext), 26 letters', type: 'text', placeholder: 'e.g. SGLBIZHJMFTRXAVKNQPDWYCUOE' },
    ],
    randomKey() {
      const leftAlphabet = shuffled(ALPHABET.split('')).join('');
      const rightAlphabet = shuffled(ALPHABET.split('')).join('');
      return { key: { leftAlphabet, rightAlphabet }, values: { leftAlphabet, rightAlphabet } };
    },
    keyFromValues(values) {
      const left = onlyLetters(values.leftAlphabet);
      const right = onlyLetters(values.rightAlphabet);
      if (left.length !== 26 || new Set(left).size !== 26) throw new Error('Left disk alphabet must contain exactly the 26 letters A-Z, each once.');
      if (right.length !== 26 || new Set(right).size !== 26) throw new Error('Right disk alphabet must contain exactly the 26 letters A-Z, each once.');
      return { leftAlphabet: left, rightAlphabet: right };
    },
    keyInfo(key) { return `left=${key.leftAlphabet} right=${key.rightAlphabet}`; },
    encrypt(pt, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of pt) {
        const i = right.indexOf(ch);
        out += left[i];
        left = chaoRemoveInsert(chaoRotate(left, i), 1, 13);
        right = chaoRemoveInsert(chaoRotate(right, i), 1, 13);
      }
      return out;
    },
    decrypt(ct, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of ct) {
        const i = left.indexOf(ch);
        out += right[i];
        left = chaoRemoveInsert(chaoRotate(left, i), 1, 13);
        right = chaoRemoveInsert(chaoRotate(right, i), 1, 13);
      }
      return out;
    },
  });

  // --- Chaocipher: Adjustable Cut Point ------------------------------------
  // Real Chaocipher's exact two-disk lookup and rotation rule (including
  // Byrne's extra step for the right disk), but the splice's reinsertion
  // point - always the nadir, position 13, i.e. diametrically opposite the
  // zenith, in Byrne's design - is a chosen parameter instead of a fixed
  // constant. Someone tinkering with "how far around the disk should the
  // extracted letter travel" has no way to know 13 (the antipodal point,
  // presumably chosen for how the physical geared disks mesh) is special,
  // and could reasonably settle on any other position instead. Cut position
  // 13 reduces this to literally the same cipher as Chaocipher (checked in
  // scripts/test_ciphers.js), so this is a strict generalization of it.
  // ---------------------------------------------------------------------
  function chaoStepCut(left, right, i, cutPosition) {
    const leftR = chaoRotate(left, i);
    const rightR = chaoRotate(right, i + 1);
    return [chaoRemoveInsert(leftR, 1, cutPosition), chaoRemoveInsert(rightR, 2, cutPosition)];
  }
  register({
    id: 'chaocipher_adjustable_cut',
    label: 'Chaocipher: Adjustable Cut Point',
    fields: [
      { name: 'leftAlphabet', label: 'Left disk alphabet (ciphertext), 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
      { name: 'rightAlphabet', label: 'Right disk alphabet (plaintext), 26 letters', type: 'text', placeholder: 'e.g. SGLBIZHJMFTRXAVKNQPDWYCUOE' },
      { name: 'cutPosition', label: 'Splice reinsertion position (1-24; Byrne\'s original design always uses 13, the disk\'s antipodal point)', type: 'number', min: 1, max: 24 },
    ],
    randomKey() {
      const leftAlphabet = shuffled(ALPHABET.split('')).join('');
      const rightAlphabet = shuffled(ALPHABET.split('')).join('');
      // Excludes 13 so a freshly-generated sample is never accidentally
      // identical to plain Chaocipher; manual entry can still choose 13.
      const choices = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
      const cutPosition = randChoice(choices);
      return { key: { leftAlphabet, rightAlphabet, cutPosition }, values: { leftAlphabet, rightAlphabet, cutPosition: String(cutPosition) } };
    },
    keyFromValues(values) {
      const left = onlyLetters(values.leftAlphabet);
      const right = onlyLetters(values.rightAlphabet);
      if (left.length !== 26 || new Set(left).size !== 26) throw new Error('Left disk alphabet must contain exactly the 26 letters A-Z, each once.');
      if (right.length !== 26 || new Set(right).size !== 26) throw new Error('Right disk alphabet must contain exactly the 26 letters A-Z, each once.');
      const cutPosition = parseInt(values.cutPosition, 10);
      if (!Number.isInteger(cutPosition) || cutPosition < 1 || cutPosition > 24) throw new Error('Splice reinsertion position must be an integer from 1 to 24.');
      return { leftAlphabet: left, rightAlphabet: right, cutPosition };
    },
    keyInfo(key) { return `left=${key.leftAlphabet} right=${key.rightAlphabet} cut=${key.cutPosition}`; },
    encrypt(pt, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of pt) {
        const i = right.indexOf(ch);
        out += left[i];
        [left, right] = chaoStepCut(left, right, i, key.cutPosition);
      }
      return out;
    },
    decrypt(ct, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of ct) {
        const i = left.indexOf(ch);
        out += right[i];
        [left, right] = chaoStepCut(left, right, i, key.cutPosition);
      }
      return out;
    },
  });

  // --- Chaocipher: Double Splice --------------------------------------------
  // Real Chaocipher's exact two-disk lookup and permutation rule, applied
  // *twice* per letter instead of once - the same disk-rotation-and-splice
  // step repeated back to back before moving on to the next plaintext
  // letter. "Scramble it twice for extra security" is a very natural
  // instinct for anyone designing a cipher by hand (this very tool's
  // Double Columnar Transposition is the same idea applied to a completely
  // different cipher family) - doubling up an already-working step is a
  // much easier mistake/embellishment to make than reasoning about whether
  // it actually buys anything.
  // ---------------------------------------------------------------------
  register({
    id: 'chaocipher_double_splice',
    label: 'Chaocipher: Double Splice',
    fields: [
      { name: 'leftAlphabet', label: 'Left disk alphabet (ciphertext), 26 letters', type: 'text', placeholder: 'e.g. XLEMFHIWOVNYRUDQCJPASGBTKZ' },
      { name: 'rightAlphabet', label: 'Right disk alphabet (plaintext), 26 letters', type: 'text', placeholder: 'e.g. SGLBIZHJMFTRXAVKNQPDWYCUOE' },
    ],
    randomKey() {
      const leftAlphabet = shuffled(ALPHABET.split('')).join('');
      const rightAlphabet = shuffled(ALPHABET.split('')).join('');
      return { key: { leftAlphabet, rightAlphabet }, values: { leftAlphabet, rightAlphabet } };
    },
    keyFromValues(values) {
      const left = onlyLetters(values.leftAlphabet);
      const right = onlyLetters(values.rightAlphabet);
      if (left.length !== 26 || new Set(left).size !== 26) throw new Error('Left disk alphabet must contain exactly the 26 letters A-Z, each once.');
      if (right.length !== 26 || new Set(right).size !== 26) throw new Error('Right disk alphabet must contain exactly the 26 letters A-Z, each once.');
      return { leftAlphabet: left, rightAlphabet: right };
    },
    keyInfo(key) { return `left=${key.leftAlphabet} right=${key.rightAlphabet}`; },
    encrypt(pt, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of pt) {
        const i = right.indexOf(ch);
        out += left[i];
        [left, right] = chaoStep(left, right, i);
        [left, right] = chaoStep(left, right, i);
      }
      return out;
    },
    decrypt(ct, key) {
      let left = key.leftAlphabet.split('');
      let right = key.rightAlphabet.split('');
      let out = '';
      for (const ch of ct) {
        const i = left.indexOf(ch);
        out += right[i];
        [left, right] = chaoStep(left, right, i);
        [left, right] = chaoStep(left, right, i);
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Move-to-Front / Move-to-Back substitution. A single keyed 26-letter
  // alphabet acts as a dynamic substitution table: to encrypt plaintext
  // letter P, find P's current position in that alphabet (0-25) - that
  // position, read straight off A=0..Z=25, IS the ciphertext letter - then
  // move P to the very front (MTF) or very back (MTB), shifting the letters
  // in between to fill the gap. Since a letter's position depends entirely
  // on how recently it was last used, frequent letters drift toward
  // whichever end they get promoted to, changing the effective substitution
  // (and the "shift distance" from a letter's original position) every
  // single letter. Decrypt is the mirror image: the ciphertext letter's
  // straight A=0..Z=25 value gives the position to read the plaintext
  // letter from, and the same move is then applied.
  // ---------------------------------------------------------------------
  function moveToFront(arr, idx) {
    const a = arr.slice();
    const letter = a.splice(idx, 1)[0];
    a.unshift(letter);
    return a;
  }
  function moveToBack(arr, idx) {
    const a = arr.slice();
    const letter = a.splice(idx, 1)[0];
    a.push(letter);
    return a;
  }
  function moveToEndEncrypt(pt, keyword, mover) {
    let alphabet = keyedAlphabet26(keyword).split('');
    let out = '';
    for (const ch of pt) {
      const idx = alphabet.indexOf(ch);
      out += numLetter(idx);
      alphabet = mover(alphabet, idx);
    }
    return out;
  }
  function moveToEndDecrypt(ct, keyword, mover) {
    let alphabet = keyedAlphabet26(keyword).split('');
    let out = '';
    for (const ch of ct) {
      const idx = letterNum(ch);
      const p = alphabet[idx];
      out += p;
      alphabet = mover(alphabet, idx);
    }
    return out;
  }
  function registerMoveToEnd(id, label, mover) {
    register({
      id,
      label,
      fields: [{ name: 'keyword', label: 'Keyword (builds the starting mixed alphabet)', type: 'text', placeholder: 'e.g. SHADOW' }],
      randomKey() {
        const keyword = pickDictionaryWord(5, 9);
        return { key: { keyword }, values: { keyword } };
      },
      keyFromValues(values) {
        const keyword = onlyLetters(values.keyword);
        validateLength(keyword, 'Keyword');
        return { keyword };
      },
      keyInfo(key) { return `keyword=${key.keyword}`; },
      encrypt(pt, key) { return moveToEndEncrypt(pt, key.keyword, mover); },
      decrypt(ct, key) { return moveToEndDecrypt(ct, key.keyword, mover); },
    });
  }
  registerMoveToEnd('move_to_front', 'Move-to-Front Substitution', moveToFront);
  registerMoveToEnd('move_to_back', 'Move-to-Back Substitution', moveToBack);

  // ---------------------------------------------------------------------
  // Dynamic Substitution (Terry Ritter, "Substitution Cipher with
  // Pseudo-Random Shuffling: The Dynamic Substitution Combiner," Cryptologia
  // 14(4): 289-303, 1990). A substitution table `table` (plain letter ->
  // cipher letter, initially the alphabet keyword's keyed alphabet) works
  // like ordinary simple substitution, but after every letter it is
  // re-arranged: the table entry just used (at the plaintext letter's
  // position) is exchanged with the entry at a second position - Ritter's
  // "Random In" port. Here that second position comes from cycling a second,
  // independent keyword letter by letter (like a repeating Vigenere key) -
  // a concrete, reproducible stand-in for the synchronized pseudo-random
  // confusion stream Ritter's design calls for: both encrypt and decrypt
  // need only the same two keywords to regenerate the identical sequence of
  // exchanges in lockstep, with no separate key-exchange problem. The
  // inverse table `inv` is kept in sync with the same swap rather than
  // rebuilt from scratch each step - Ritter's own point that dynamic
  // substitution needs both the table and its inverse present throughout,
  // even though only one is used to move data on either end.
  // ---------------------------------------------------------------------
  function dynSubInit(alphabetKeyword) {
    const table = keyedAlphabet26(alphabetKeyword).split(''); // table[x] = cipher letter for plain letter x
    const inv = new Array(26); // inv[y] = plain letter for cipher letter y
    table.forEach((ch, x) => { inv[letterNum(ch)] = numLetter(x); });
    return { table, inv };
  }
  function dynSubSwap(state, x, j) {
    const y = state.table[x];
    const yj = state.table[j];
    state.table[x] = yj;
    state.table[j] = y;
    state.inv[letterNum(yj)] = numLetter(x);
    state.inv[letterNum(y)] = numLetter(j);
  }
  function dynSubEncrypt(pt, alphabetKeyword, confusionKeyword) {
    const state = dynSubInit(alphabetKeyword);
    let out = '';
    for (let i = 0; i < pt.length; i++) {
      const x = letterNum(pt[i]);
      const y = state.table[x];
      out += y;
      const j = letterNum(confusionKeyword[i % confusionKeyword.length]);
      dynSubSwap(state, x, j);
    }
    return out;
  }
  function dynSubDecrypt(ct, alphabetKeyword, confusionKeyword) {
    const state = dynSubInit(alphabetKeyword);
    let out = '';
    for (let i = 0; i < ct.length; i++) {
      const y = ct[i];
      const p = state.inv[letterNum(y)];
      out += p;
      const x = letterNum(p);
      const j = letterNum(confusionKeyword[i % confusionKeyword.length]);
      dynSubSwap(state, x, j);
    }
    return out;
  }
  register({
    id: 'dynamic_substitution',
    label: 'Dynamic Substitution (Ritter)',
    fields: [
      { name: 'alphabetKeyword', label: 'Alphabet keyword (builds the starting substitution table)', type: 'text', placeholder: 'e.g. PALIMPSEST' },
      { name: 'confusionKeyword', label: 'Confusion keyword (drives the swap at each step; cycles like a Vigenère key)', type: 'text', placeholder: 'e.g. SHUFFLE' },
    ],
    randomKey() {
      const [alphabetKeyword, confusionKeyword] = pickDistinctDictionaryWords(2, 5, 9);
      return { key: { alphabetKeyword, confusionKeyword }, values: { alphabetKeyword, confusionKeyword } };
    },
    keyFromValues(values) {
      const alphabetKeyword = onlyLetters(values.alphabetKeyword);
      const confusionKeyword = onlyLetters(values.confusionKeyword);
      validateLength(alphabetKeyword, 'Alphabet keyword');
      validateLength(confusionKeyword, 'Confusion keyword');
      return { alphabetKeyword, confusionKeyword };
    },
    keyInfo(key) { return `alphabet=${key.alphabetKeyword}, confusion=${key.confusionKeyword}`; },
    encrypt(pt, key) { return dynSubEncrypt(pt, key.alphabetKeyword, key.confusionKeyword); },
    decrypt(ct, key) { return dynSubDecrypt(ct, key.alphabetKeyword, key.confusionKeyword); },
  });

  // ---------------------------------------------------------------------
  // Vigenere / Beaufort / Porta / Autokey / Running key (all straight-alphabet,
  // repeating- or extending-key polyalphabetic ciphers)
  // ---------------------------------------------------------------------
  register({
    id: 'vigenere',
    label: 'Vigenere',
    fields: [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. LEMON' }],
    randomKey() {
      const keyword = pickDictionaryWord(4, 10);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      const k = onlyLetters(values.keyword);
      validateLength(k, 'Keyword');
      return { keyword: k };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    encrypt(pt, key) {
      const k = key.keyword;
      return pt.split('').map((ch, i) => numLetter(letterNum(ch) + letterNum(k[i % k.length]))).join('');
    },
    decrypt(ct, key) {
      const k = key.keyword;
      return ct.split('').map((ch, i) => numLetter(letterNum(ch) - letterNum(k[i % k.length]))).join('');
    },
  });

  register({
    id: 'beaufort',
    label: 'Beaufort',
    fields: [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. FORTIFICATION' }],
    randomKey() {
      const keyword = pickDictionaryWord(4, 10);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      const k = onlyLetters(values.keyword);
      validateLength(k, 'Keyword');
      return { keyword: k };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    // Beaufort is self-reciprocal: C = K - P, and P = K - C use the same formula.
    encrypt(pt, key) {
      const k = key.keyword;
      return pt.split('').map((ch, i) => numLetter(letterNum(k[i % k.length]) - letterNum(ch))).join('');
    },
    decrypt(ct, key) {
      const k = key.keyword;
      return ct.split('').map((ch, i) => numLetter(letterNum(k[i % k.length]) - letterNum(ch))).join('');
    },
  });

  register({
    id: 'porta',
    label: 'Porta',
    fields: [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. PORTA' }],
    randomKey() {
      const keyword = pickDictionaryWord(4, 10);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      const k = onlyLetters(values.keyword);
      validateLength(k, 'Keyword');
      return { keyword: k };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    // Porta is self-reciprocal (13 reciprocal alphabets selected by key-letter pair group).
    encrypt(pt, key) {
      const k = key.keyword;
      return pt.split('').map((ch, i) => {
        const g = Math.floor(letterNum(k[i % k.length]) / 2); // 0-12
        const p = letterNum(ch);
        if (p < 13) return numLetter(13 + mod(p + g, 13));
        return numLetter(mod((p - 13) - g, 13));
      }).join('');
    },
    decrypt(ct, key) { return CIPHERS.porta.encrypt(ct, key); },
  });

  register({
    id: 'autokey',
    label: 'Autokey',
    fields: [{ name: 'primer', label: 'Primer keyword', type: 'text', placeholder: 'e.g. QUEEN' }],
    randomKey() {
      const primer = pickDictionaryWord(4, 10);
      return { key: { primer }, values: { primer } };
    },
    keyFromValues(values) {
      const p = onlyLetters(values.primer);
      validateLength(p, 'Primer keyword');
      return { primer: p };
    },
    keyInfo(key) { return `primer=${key.primer}`; },
    encrypt(pt, key) {
      const stream = (key.primer + pt).slice(0, pt.length);
      return pt.split('').map((ch, i) => numLetter(letterNum(ch) + letterNum(stream[i]))).join('');
    },
    decrypt(ct, key) {
      let pt = '';
      const primer = key.primer;
      for (let i = 0; i < ct.length; i++) {
        const kch = i < primer.length ? primer[i] : pt[i - primer.length];
        pt += numLetter(letterNum(ct[i]) - letterNum(kch));
      }
      return pt;
    },
  });

  // Straight-alphabet running key: C = P + K (mod 26), K = a long,
  // non-repeating passage of text at least as long as the plaintext. Shared
  // engine for the standalone "Running Key" cipher just below, and for the
  // two running-key-plus-transposition ciphers further down. (See "Running
  // Key I - IV" further below for the keyed-alphabet variants of this same
  // running-key idea, mirroring Quagmire's four plain/cipher-alphabet
  // combinations.)
  function runningKeyStraightRandomKey(opts) {
    const ptLen = (opts && opts.ptLength) || 97;
    const corpora = global.CIPHERGEN_CORPORA || [];
    for (let tries = 0; tries < 50; tries++) {
      const src = randChoice(corpora);
      if (src.text.length < ptLen + 2) continue;
      const start = randInt(0, src.text.length - ptLen - 1);
      let excerpt = src.text.substr(start, ptLen + 40).replace(/ /g, '');
      if (excerpt.length >= ptLen) {
        const keyText = excerpt.slice(0, ptLen);
        return { key: { keyText, source: src.file, offset: start }, values: { keyText } };
      }
    }
    // fallback: repeat a dictionary word to reach length
    const w = pickDictionaryWord(4, 10);
    let keyText = '';
    while (keyText.length < ptLen) keyText += w;
    keyText = keyText.slice(0, ptLen);
    return { key: { keyText }, values: { keyText } };
  }
  function runningKeyStraightKeyFromValues(values) {
    const k = onlyLetters(values.keyText);
    validateLength(k, 'Key text');
    return { keyText: k };
  }
  function runningKeyStraightKeyInfo(key) {
    return `key=${key.keyText}${key.source ? ` (source=${key.source}@${key.offset})` : ''}`;
  }
  function runningKeyStraightEncrypt(pt, key) {
    if (key.keyText.length < pt.length) throw new Error('Running key text is shorter than the plaintext.');
    return pt.split('').map((ch, i) => numLetter(letterNum(ch) + letterNum(key.keyText[i]))).join('');
  }
  function runningKeyStraightDecrypt(ct, key) {
    if (key.keyText.length < ct.length) throw new Error('Running key text is shorter than the ciphertext.');
    return ct.split('').map((ch, i) => numLetter(letterNum(ch) - letterNum(key.keyText[i]))).join('');
  }

  // Standalone Running Key: both plaintext and ciphertext alphabets are
  // straight (unkeyed) A-Z - the one plain/cipher-alphabet combination
  // Running Key I-IV below don't cover, since each of those keys at least
  // one side. Also used as-is by the two running-key-plus-transposition
  // ciphers further down.
  register({
    id: 'running_key',
    label: 'Running Key',
    fields: [{ name: 'keyText', label: 'Key text (letters only, at least as long as the plaintext)', type: 'textarea', placeholder: 'a long passage of key text...' }],
    randomKey(opts) { return runningKeyStraightRandomKey(opts); },
    keyFromValues(values) { return runningKeyStraightKeyFromValues(values); },
    keyInfo(key) { return runningKeyStraightKeyInfo(key); },
    encrypt(pt, key) { return runningKeyStraightEncrypt(pt, key); },
    decrypt(ct, key) { return runningKeyStraightDecrypt(ct, key); },
  });

  // Running Key ACA: the ACA "Cryptogram" RUNNING KEY variant
  // (cryptogram.org/downloads/aca.info/ciphers/RunningKey.pdf). A single
  // passage is split in half; the first half is never transmitted and acts
  // purely as the key for encrypting the second half (straight Vigenere -
  // same encrypt/decrypt math as the standalone Running Key above). What
  // makes this the ACA variant specifically (rather than just another
  // "Running Key" with an unrelated key) is that the key is a genuine
  // continuation of the same passage, not independent text - so during
  // generation the key is sourced as the text immediately preceding the
  // chosen plaintext in the same corpus source, falling back to an
  // unrelated excerpt (like standalone Running Key) only when the
  // plaintext was selected too close to the start of its source to have
  // that much preceding text.
  register({
    id: 'running_key_aca',
    label: 'Running Key ACA',
    fields: [{ name: 'keyText', label: 'Key text (the other half of the passage, letters only, at least as long as the plaintext)', type: 'textarea', placeholder: 'the text that immediately precedes the plaintext...' }],
    randomKey(opts) {
      const ptLen = (opts && opts.ptLength) || 97;
      const preceding = (opts && opts.precedingText) || '';
      if (preceding.length >= ptLen) {
        const keyText = preceding.slice(preceding.length - ptLen);
        return { key: { keyText }, values: { keyText } };
      }
      return runningKeyStraightRandomKey(opts); // not enough adjacent context - fall back to an unrelated excerpt
    },
    keyFromValues(values) { return runningKeyStraightKeyFromValues(values); },
    keyInfo(key) { return runningKeyStraightKeyInfo(key); },
    encrypt(pt, key) { return runningKeyStraightEncrypt(pt, key); },
    decrypt(ct, key) { return runningKeyStraightDecrypt(ct, key); },
  });

  // ---------------------------------------------------------------------
  // Quagmire I - IV
  // Formulas verified against the ACA "Cryptogram" reference examples
  // (QuagmireI/II/III/IV.pdf) and, for Quagmire III, against the real
  // Kryptos K1/K2 plaintext-keyword-indicator triples.
  // ---------------------------------------------------------------------
  function quagmireFields(withKeyword2) {
    const f = [
      { name: 'keyword1', label: withKeyword2 ? 'Keyword 1 (plaintext alphabet)' : 'Keyword', type: 'text', placeholder: 'e.g. KRYPTOS' },
    ];
    if (withKeyword2) f.push({ name: 'keyword2', label: 'Keyword 2 (ciphertext alphabet)', type: 'text', placeholder: 'e.g. ABSCISSA' });
    f.push({ name: 'indicator', label: 'Indicator (cycle) word', type: 'text', placeholder: 'e.g. PALIMPSEST' });
    return f;
  }

  function quagmireRandomKey(withKeyword2) {
    const words = withKeyword2 ? pickDistinctDictionaryWords(3, 5, 9) : pickDistinctDictionaryWords(2, 5, 9);
    const keyword1 = words[0];
    const keyword2 = withKeyword2 ? words[1] : undefined;
    const indicator = withKeyword2 ? words[2] : words[1];
    const key = { keyword1, indicator };
    const values = { keyword1, indicator };
    if (withKeyword2) { key.keyword2 = keyword2; values.keyword2 = keyword2; }
    return { key, values };
  }

  function quagmireKeyFromValues(values, withKeyword2) {
    const keyword1 = onlyLetters(values.keyword1);
    const indicator = onlyLetters(values.indicator);
    validateLength(keyword1, 'Keyword 1');
    validateLength(indicator, 'Indicator word');
    const key = { keyword1, indicator };
    if (withKeyword2) {
      const keyword2 = onlyLetters(values.keyword2);
      validateLength(keyword2, 'Keyword 2');
      key.keyword2 = keyword2;
    }
    return key;
  }

  // Quagmire I: keyed plaintext alphabet, straight ciphertext alphabet.
  register({
    id: 'quagmire1',
    label: 'Quagmire I',
    fields: quagmireFields(false),
    randomKey() { return quagmireRandomKey(false); },
    keyFromValues(values) { return quagmireKeyFromValues(values, false); },
    keyInfo(key) { return `keyword=${key.keyword1} indicator=${key.indicator}`; },
    encrypt(pt, key) {
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const anchor = Minv[0]; // position of 'A' within M
      const ind = key.indicator;
      return pt.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(letterNum(k) - anchor + Minv[letterNum(ch)], 26);
        return numLetter(idx);
      }).join('');
    },
    decrypt(ct, key) {
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const anchor = Minv[0];
      const ind = key.indicator;
      return ct.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(letterNum(ch) - letterNum(k) + anchor, 26);
        return M[idx];
      }).join('');
    },
  });

  // Quagmire II: straight plaintext alphabet, keyed ciphertext alphabet.
  register({
    id: 'quagmire2',
    label: 'Quagmire II',
    fields: quagmireFields(false),
    randomKey() { return quagmireRandomKey(false); },
    keyFromValues(values) { return quagmireKeyFromValues(values, false); },
    keyInfo(key) { return `keyword=${key.keyword1} indicator=${key.indicator}`; },
    encrypt(pt, key) {
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const ind = key.indicator;
      return pt.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(Minv[letterNum(k)] + letterNum(ch), 26);
        return M[idx];
      }).join('');
    },
    decrypt(ct, key) {
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const ind = key.indicator;
      return ct.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(Minv[letterNum(ch)] - Minv[letterNum(k)], 26);
        return numLetter(idx);
      }).join('');
    },
  });

  // Quagmire III: same keyed alphabet used for both plaintext and ciphertext.
  register({
    id: 'quagmire3',
    label: 'Quagmire III',
    fields: quagmireFields(false),
    randomKey() { return quagmireRandomKey(false); },
    keyFromValues(values) { return quagmireKeyFromValues(values, false); },
    keyInfo(key) { return `keyword=${key.keyword1} indicator=${key.indicator}`; },
    encrypt(pt, key) {
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const ind = key.indicator;
      return pt.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(Minv[letterNum(k)] + Minv[letterNum(ch)], 26);
        return M[idx];
      }).join('');
    },
    decrypt(ct, key) {
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const ind = key.indicator;
      return ct.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(Minv[letterNum(ch)] - Minv[letterNum(k)], 26);
        return M[idx];
      }).join('');
    },
  });

  // Quagmire IV: independent keyed alphabets for plaintext and ciphertext.
  register({
    id: 'quagmire4',
    label: 'Quagmire IV',
    fields: quagmireFields(true),
    randomKey() { return quagmireRandomKey(true); },
    keyFromValues(values) { return quagmireKeyFromValues(values, true); },
    keyInfo(key) { return `keyword1=${key.keyword1} keyword2=${key.keyword2} indicator=${key.indicator}`; },
    encrypt(pt, key) {
      const M1 = keyedAlphabet26(key.keyword1);
      const M2 = keyedAlphabet26(key.keyword2);
      const M1inv = new Array(26); for (let i = 0; i < 26; i++) M1inv[letterNum(M1[i])] = i;
      const M2inv = new Array(26); for (let i = 0; i < 26; i++) M2inv[letterNum(M2[i])] = i;
      const ind = key.indicator;
      return pt.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(M2inv[letterNum(k)] + M1inv[letterNum(ch)], 26);
        return M2[idx];
      }).join('');
    },
    decrypt(ct, key) {
      const M1 = keyedAlphabet26(key.keyword1);
      const M2 = keyedAlphabet26(key.keyword2);
      const M1inv = new Array(26); for (let i = 0; i < 26; i++) M1inv[letterNum(M1[i])] = i;
      const M2inv = new Array(26); for (let i = 0; i < 26; i++) M2inv[letterNum(M2[i])] = i;
      const ind = key.indicator;
      return ct.split('').map((ch, i) => {
        const k = ind[i % ind.length];
        const idx = mod(M2inv[letterNum(ch)] - M2inv[letterNum(k)], 26);
        return M1[idx];
      }).join('');
    },
  });

  // ---------------------------------------------------------------------
  // Running Key I - IV
  // Same four plain/cipher-alphabet combinations as Quagmire I-IV, but the
  // short indicator word that cycles is replaced by a long, non-repeating
  // running key text (at least as long as the plaintext) - one key letter
  // per plaintext letter, sourced from a random corpus excerpt, same as the
  // plain (straight-alphabet) running key mechanism above.
  // ---------------------------------------------------------------------
  function runningKeyVariantFields(withKeyword2) {
    const f = [
      { name: 'keyword1', label: withKeyword2 ? 'Keyword 1 (plaintext alphabet)' : 'Keyword', type: 'text', placeholder: 'e.g. KRYPTOS' },
    ];
    if (withKeyword2) f.push({ name: 'keyword2', label: 'Keyword 2 (ciphertext alphabet)', type: 'text', placeholder: 'e.g. ABSCISSA' });
    f.push({ name: 'keyText', label: 'Running key text (letters only, at least as long as the plaintext)', type: 'textarea', placeholder: 'a long passage of key text...' });
    return f;
  }

  function runningKeyVariantRandomKey(withKeyword2, opts) {
    const words = withKeyword2 ? pickDistinctDictionaryWords(2, 5, 9) : [pickDictionaryWord(5, 9)];
    const keyword1 = words[0];
    const rk = runningKeyStraightRandomKey(opts);
    const key = { keyword1, runningKey: rk.key };
    const values = { keyword1, keyText: rk.values.keyText };
    if (withKeyword2) { key.keyword2 = words[1]; values.keyword2 = words[1]; }
    return { key, values };
  }

  function runningKeyVariantKeyFromValues(values, withKeyword2) {
    const keyword1 = onlyLetters(values.keyword1);
    validateLength(keyword1, withKeyword2 ? 'Keyword 1' : 'Keyword');
    const key = { keyword1, runningKey: runningKeyStraightKeyFromValues({ keyText: values.keyText }) };
    if (withKeyword2) {
      const keyword2 = onlyLetters(values.keyword2);
      validateLength(keyword2, 'Keyword 2');
      key.keyword2 = keyword2;
    }
    return key;
  }

  // Running Key I: keyed plaintext alphabet, straight ciphertext alphabet.
  register({
    id: 'running_key1',
    label: 'Running Key I',
    fields: runningKeyVariantFields(false),
    randomKey(opts) { return runningKeyVariantRandomKey(false, opts); },
    keyFromValues(values) { return runningKeyVariantKeyFromValues(values, false); },
    keyInfo(key) { return `keyword=${key.keyword1} ${runningKeyStraightKeyInfo(key.runningKey)}`; },
    encrypt(pt, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < pt.length) throw new Error('Running key text is shorter than the plaintext.');
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const anchor = Minv[0]; // position of 'A' within M
      return pt.split('').map((ch, i) => {
        const idx = mod(letterNum(kt[i]) - anchor + Minv[letterNum(ch)], 26);
        return numLetter(idx);
      }).join('');
    },
    decrypt(ct, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < ct.length) throw new Error('Running key text is shorter than the ciphertext.');
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      const anchor = Minv[0];
      return ct.split('').map((ch, i) => {
        const idx = mod(letterNum(ch) - letterNum(kt[i]) + anchor, 26);
        return M[idx];
      }).join('');
    },
  });

  // Running Key II: straight plaintext alphabet, keyed ciphertext alphabet.
  register({
    id: 'running_key2',
    label: 'Running Key II',
    fields: runningKeyVariantFields(false),
    randomKey(opts) { return runningKeyVariantRandomKey(false, opts); },
    keyFromValues(values) { return runningKeyVariantKeyFromValues(values, false); },
    keyInfo(key) { return `keyword=${key.keyword1} ${runningKeyStraightKeyInfo(key.runningKey)}`; },
    encrypt(pt, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < pt.length) throw new Error('Running key text is shorter than the plaintext.');
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      return pt.split('').map((ch, i) => {
        const idx = mod(Minv[letterNum(kt[i])] + letterNum(ch), 26);
        return M[idx];
      }).join('');
    },
    decrypt(ct, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < ct.length) throw new Error('Running key text is shorter than the ciphertext.');
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      return ct.split('').map((ch, i) => {
        const idx = mod(Minv[letterNum(ch)] - Minv[letterNum(kt[i])], 26);
        return numLetter(idx);
      }).join('');
    },
  });

  // Running Key III: same keyed alphabet used for both plaintext and ciphertext.
  register({
    id: 'running_key3',
    label: 'Running Key III',
    fields: runningKeyVariantFields(false),
    randomKey(opts) { return runningKeyVariantRandomKey(false, opts); },
    keyFromValues(values) { return runningKeyVariantKeyFromValues(values, false); },
    keyInfo(key) { return `keyword=${key.keyword1} ${runningKeyStraightKeyInfo(key.runningKey)}`; },
    encrypt(pt, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < pt.length) throw new Error('Running key text is shorter than the plaintext.');
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      return pt.split('').map((ch, i) => {
        const idx = mod(Minv[letterNum(kt[i])] + Minv[letterNum(ch)], 26);
        return M[idx];
      }).join('');
    },
    decrypt(ct, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < ct.length) throw new Error('Running key text is shorter than the ciphertext.');
      const M = keyedAlphabet26(key.keyword1);
      const Minv = new Array(26);
      for (let i = 0; i < 26; i++) Minv[letterNum(M[i])] = i;
      return ct.split('').map((ch, i) => {
        const idx = mod(Minv[letterNum(ch)] - Minv[letterNum(kt[i])], 26);
        return M[idx];
      }).join('');
    },
  });

  // Running Key IV: independent keyed alphabets for plaintext and ciphertext.
  register({
    id: 'running_key4',
    label: 'Running Key IV',
    fields: runningKeyVariantFields(true),
    randomKey(opts) { return runningKeyVariantRandomKey(true, opts); },
    keyFromValues(values) { return runningKeyVariantKeyFromValues(values, true); },
    keyInfo(key) { return `keyword1=${key.keyword1} keyword2=${key.keyword2} ${runningKeyStraightKeyInfo(key.runningKey)}`; },
    encrypt(pt, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < pt.length) throw new Error('Running key text is shorter than the plaintext.');
      const M1 = keyedAlphabet26(key.keyword1);
      const M2 = keyedAlphabet26(key.keyword2);
      const M1inv = new Array(26); for (let i = 0; i < 26; i++) M1inv[letterNum(M1[i])] = i;
      const M2inv = new Array(26); for (let i = 0; i < 26; i++) M2inv[letterNum(M2[i])] = i;
      return pt.split('').map((ch, i) => {
        const idx = mod(M2inv[letterNum(kt[i])] + M1inv[letterNum(ch)], 26);
        return M2[idx];
      }).join('');
    },
    decrypt(ct, key) {
      const kt = key.runningKey.keyText;
      if (kt.length < ct.length) throw new Error('Running key text is shorter than the ciphertext.');
      const M1 = keyedAlphabet26(key.keyword1);
      const M2 = keyedAlphabet26(key.keyword2);
      const M1inv = new Array(26); for (let i = 0; i < 26; i++) M1inv[letterNum(M1[i])] = i;
      const M2inv = new Array(26); for (let i = 0; i < 26; i++) M2inv[letterNum(M2[i])] = i;
      return ct.split('').map((ch, i) => {
        const idx = mod(M2inv[letterNum(ch)] - M2inv[letterNum(kt[i])], 26);
        return M1[idx];
      }).join('');
    },
  });

  // ---------------------------------------------------------------------
  // "Looks like Chaocipher" ciphers.
  //
  // A classifier that flags something as "probably Chaocipher" almost
  // certainly isn't detecting Chaocipher's specific disk-splicing mechanism
  // (that's invisible in ciphertext alone) - it's detecting a *statistical
  // signature*: aperiodic (no repeating period a Kasiski/IC-style scan can
  // find within a practical message length), close to flat letter
  // frequency, and monoalphabetic-per-position (exactly one ciphertext
  // letter per plaintext letter - no fractionation into coordinate pairs
  // like ADFGX/Bifid, no multi-letter blocks like Hill). That's an
  // equivalence class, not a single mechanism, and Chaocipher (with its own
  // four variants above) is only one inhabitant of it. The four ciphers
  // below are unrelated to Chaocipher and to each other in mechanism - a
  // transcendental constant's digit expansion, a numeric recurrence, a
  // dual-tap autokey, and a cellular automaton - but each was chosen
  // specifically because it lands in the same class, as a way of asking
  // whether a classifier keying on the statistical fingerprint alone will
  // false-positive on all of them. All four are additive stream ciphers at
  // heart (C = P + K mod 26, K produced by very different means), which
  // "no detectable period" and "flat frequency" already implies is the
  // easiest way to land in this class deliberately - so all four reuse the
  // exact same, already-verified Vigenere-style addition
  // (runningKeyStraightEncrypt/Decrypt above) once they've produced K.
  // ---------------------------------------------------------------------

  // --- Transcendental Running Key ------------------------------------------
  // The key is "start at digit N of pi (or e)" - nothing else needs to be
  // shared or stored, since both parties can independently (re)compute the
  // same digits from the constant's own definition. Two decimal digits at a
  // time (00-99, reduced mod 26) become one keystream letter. Because pi
  // and e are provably irrational, their decimal expansions never repeat -
  // no period exists at all, let alone a short detectable one - and their
  // digits pass standard statistical randomness tests, which is exactly
  // "flat frequency" for this purpose. (This is a real, if niche, idea in
  // amateur cryptography - "why memorize or hide a key when you can just
  // agree on which transcendental number, and where to start?") Digits
  // beyond what's precomputed in js/data/transcendental_digits.js aren't
  // available, so - like Running Key's own "text shorter than the
  // plaintext" limit - very long requests starting near the end of the
  // precomputed digits will fail with a clear error rather than silently
  // running out.
  // ---------------------------------------------------------------------
  const TRANSCENDENTAL_NAMES = { pi: 'pi (3.14159...)', e: 'e (2.71828...)' };
  function transcendentalKeyStream(constant, offset, length) {
    const digits = (global.CIPHERGEN_TRANSCENDENTAL_DIGITS || {})[constant];
    if (!digits) throw new Error(`Unknown constant "${constant}".`);
    const needed = length * 2;
    if (offset + needed > digits.length) {
      throw new Error(`Only ${digits.length} digits of ${TRANSCENDENTAL_NAMES[constant] || constant} are precomputed; offset ${offset} plus the ${needed} digits this message needs (2 per letter) goes past the end. Try a smaller offset or a shorter message.`);
    }
    let out = '';
    for (let i = 0; i < length; i++) {
      out += numLetter(parseInt(digits.substr(offset + i * 2, 2), 10) % 26);
    }
    return out;
  }
  register({
    id: 'transcendental_running_key',
    label: 'Transcendental Running Key',
    fields: [
      { name: 'constant', label: 'Constant ("pi" or "e")', type: 'text', placeholder: 'pi' },
      { name: 'offset', label: 'Starting digit offset (0-based, into the decimal expansion)', type: 'number', min: 0 },
    ],
    randomKey(opts) {
      const ptLength = (opts && opts.ptLength) || 97;
      const constant = randChoice(Object.keys(TRANSCENDENTAL_NAMES));
      const digits = global.CIPHERGEN_TRANSCENDENTAL_DIGITS[constant];
      const maxOffset = Math.max(0, digits.length - ptLength * 2 - 2);
      const offset = randInt(0, maxOffset);
      return { key: { constant, offset }, values: { constant, offset: String(offset) } };
    },
    keyFromValues(values) {
      const raw = (values.constant || '').trim().toLowerCase().replace(/[^a-z]/g, '');
      const constant = (raw === 'pi') ? 'pi' : (raw === 'e') ? 'e' : null;
      if (!constant) throw new Error('Constant must be "pi" or "e".');
      const offset = parseInt(values.offset, 10);
      if (!Number.isInteger(offset) || offset < 0) throw new Error('Offset must be a non-negative integer.');
      return { constant, offset };
    },
    keyInfo(key) { return `constant=${key.constant} offset=${key.offset}`; },
    encrypt(pt, key) { return runningKeyStraightEncrypt(pt, { keyText: transcendentalKeyStream(key.constant, key.offset, pt.length) }); },
    decrypt(ct, key) { return runningKeyStraightDecrypt(ct, { keyText: transcendentalKeyStream(key.constant, key.offset, ct.length) }); },
  });

  // --- Linear Congruential Keystream ---------------------------------------
  // A hand-computable numeric recurrence - X[n+1] = (a*X[n] + c) mod m,
  // the classic "linear congruential generator" used in countless real
  // pseudorandom number generators - reduced mod 26 to give one keystream
  // letter per step. With m a power of 10 (so a person could genuinely
  // grind through the multiply-add-and-drop-the-high-digits by hand) and
  // a,c chosen to satisfy the Hull-Dobell theorem (a ≡ 1 mod 20, c coprime
  // to 10, for m = 10^k, k>=2), the generator visits all m states before
  // repeating - so for any message well under m letters, no period is
  // detectable at all, even though one technically exists (this is the
  // same honest caveat Enigma/Typex's rotor-cycle "no detectable period"
  // already carries). randomKey() always picks Hull-Dobell-satisfying
  // parameters; manual entry allows any integers, including ones that
  // produce a short, weak period - that's the user's own experiment.
  // ---------------------------------------------------------------------
  function lcgKeyStream(a, c, m, seed, length) {
    let x = mod(seed, m);
    let out = '';
    for (let i = 0; i < length; i++) {
      x = mod(a * x + c, m);
      out += numLetter(mod(x, 26));
    }
    return out;
  }
  register({
    id: 'lcg_keystream',
    label: 'Linear Congruential Keystream',
    fields: [
      { name: 'multiplier', label: 'Multiplier (a)', type: 'number', min: 1 },
      { name: 'increment', label: 'Increment (c)', type: 'number', min: 0 },
      { name: 'modulus', label: 'Modulus (m)', type: 'number', min: 26 },
      { name: 'seed', label: 'Seed (X0, 0 to m-1)', type: 'number', min: 0 },
    ],
    randomKey() {
      const modulus = randChoice([10000, 100000, 1000000]);
      const steps20 = Math.floor((modulus - 1) / 20);
      const multiplier = 1 + 20 * randInt(1, Math.max(1, steps20));
      let increment;
      do { increment = randInt(1, modulus - 1); } while (increment % 2 === 0 || increment % 5 === 0);
      const seed = randInt(0, modulus - 1);
      const key = { multiplier, increment, modulus, seed };
      return { key, values: { multiplier: String(multiplier), increment: String(increment), modulus: String(modulus), seed: String(seed) } };
    },
    keyFromValues(values) {
      const multiplier = parseInt(values.multiplier, 10);
      const increment = parseInt(values.increment, 10);
      const modulus = parseInt(values.modulus, 10);
      const seed = parseInt(values.seed, 10);
      if (!Number.isInteger(modulus) || modulus < 26) throw new Error('Modulus must be an integer >= 26.');
      if (!Number.isInteger(multiplier) || multiplier < 1) throw new Error('Multiplier must be a positive integer.');
      if (!Number.isInteger(increment) || increment < 0) throw new Error('Increment must be a non-negative integer.');
      if (!Number.isInteger(seed) || seed < 0 || seed >= modulus) throw new Error('Seed must be an integer from 0 to m-1.');
      return { multiplier, increment, modulus, seed };
    },
    keyInfo(key) { return `a=${key.multiplier} c=${key.increment} m=${key.modulus} seed=${key.seed}`; },
    encrypt(pt, key) { return runningKeyStraightEncrypt(pt, { keyText: lcgKeyStream(key.multiplier, key.increment, key.modulus, key.seed, pt.length) }); },
    decrypt(ct, key) { return runningKeyStraightDecrypt(ct, { keyText: lcgKeyStream(key.multiplier, key.increment, key.modulus, key.seed, ct.length) }); },
  });

  // --- Lagged Fibonacci Autokey ---------------------------------------------
  // Ordinary (single-lag) Autokey above uses the plaintext itself, shifted
  // by the primer's length, as the running key. This generalizes that to
  // two taps combined by addition - K[i] = P[i-lag1] + P[i-lag2] (mod 26) -
  // the letter-cipher analogue of a lagged Fibonacci generator, a real
  // family of pseudorandom generators built the same way (X[n] =
  // X[n-lag1] OP X[n-lag2]). The lag pairs offered are literally
  // consecutive Fibonacci numbers (1,2), (2,3), (3,5), (5,8), (8,13), so
  // "Fibonacci" describes both which positions feed the recurrence and the
  // fact that it's a two-term additive recurrence at all. A primer of
  // max(lag1,lag2) letters seeds the positions before the message starts;
  // decryption works because by the time position i is decrypted, both
  // P[i-lag1] and P[i-lag2] are already known (either from the primer or
  // from earlier in the message), exactly as ordinary Autokey's own single
  // tap already relies on.
  // ---------------------------------------------------------------------
  const FIBONACCI_LAG_PAIRS = [[1, 2], [2, 3], [3, 5], [5, 8], [8, 13]];
  function laggedFibonacciProcess(text, key, isEncrypt) {
    const { lag1, lag2, primer } = key;
    const stream = primer.split('');
    let out = '';
    for (let i = 0; i < text.length; i++) {
      const idx = stream.length;
      const k = mod(letterNum(stream[idx - lag1]) + letterNum(stream[idx - lag2]), 26);
      let p;
      if (isEncrypt) {
        p = text[i];
        out += numLetter(letterNum(p) + k);
      } else {
        p = numLetter(letterNum(text[i]) - k);
        out += p;
      }
      stream.push(p);
    }
    return out;
  }
  register({
    id: 'lagged_fibonacci_autokey',
    label: 'Lagged Fibonacci Autokey',
    fields: [
      { name: 'lags', label: 'Lag pair (two Fibonacci numbers, e.g. 3,5)', type: 'text', placeholder: '3,5' },
      { name: 'primer', label: 'Primer (exactly max(lag1,lag2) letters, covering the positions immediately before the message)', type: 'text', placeholder: 'e.g. HAWKS' },
    ],
    randomKey() {
      const [lag1, lag2] = randChoice(FIBONACCI_LAG_PAIRS);
      const primer = shuffled(ALPHABET.split('')).slice(0, Math.max(lag1, lag2)).join('');
      return { key: { lag1, lag2, primer }, values: { lags: `${lag1},${lag2}`, primer } };
    },
    keyFromValues(values) {
      const parts = (values.lags || '').split(/[,\s]+/).filter(Boolean).map((v) => parseInt(v, 10));
      if (parts.length !== 2 || parts.some((v) => !Number.isInteger(v) || v < 1) || parts[0] === parts[1]) {
        throw new Error('Specify two distinct positive lag values (e.g. 3,5).');
      }
      const [lag1, lag2] = parts;
      const primer = onlyLetters(values.primer);
      const needed = Math.max(lag1, lag2);
      if (primer.length !== needed) throw new Error(`Primer must be exactly ${needed} letters long (max of the two lags).`);
      return { lag1, lag2, primer };
    },
    keyInfo(key) { return `lags=${key.lag1},${key.lag2} primer=${key.primer}`; },
    encrypt(pt, key) { return laggedFibonacciProcess(pt, key, true); },
    decrypt(ct, key) { return laggedFibonacciProcess(ct, key, false); },
  });

  // --- Cellular Automaton Running Key (Rule 30) -----------------------------
  // Wolfram's "Rule 30" elementary cellular automaton - each cell's next
  // state is (left XOR (center OR right)) - is a genuine, real-world
  // example of simple deterministic rules producing output that passes
  // standard statistical randomness tests; a version of it was Mathematica's
  // own default random-number generator for years, taking the center
  // column's bit each generation as the output stream. Here, a keyword
  // seeds the initial row (tiled to fill it), `startGeneration` generations
  // are run and discarded as a warm-up, and every 5 further generations'
  // worth of center-column bits become one keystream letter (0-31, reduced
  // mod 26). The automaton's 101-cell row is a finite state machine, so it
  // is technically periodic - but its state space (2^101 possible rows) is
  // large enough that no period is detectable within any practical message
  // length, the same honest caveat as the LCG cipher above.
  // ---------------------------------------------------------------------
  const RULE30_WIDTH = 101;
  function rule30InitialRow(keyword, width) {
    const base = [];
    for (const ch of onlyLetters(keyword)) {
      const v = letterNum(ch);
      for (let b = 4; b >= 0; b--) base.push((v >> b) & 1);
    }
    if (base.length === 0) base.push(1);
    return Array.from({ length: width }, (_, i) => base[i % base.length]);
  }
  function rule30Step(row) {
    const n = row.length;
    const next = new Array(n);
    for (let i = 0; i < n; i++) {
      const left = row[mod(i - 1, n)], center = row[i], right = row[mod(i + 1, n)];
      next[i] = left ^ (center | right);
    }
    return next;
  }
  function rule30KeyStream(keyword, startGeneration, length) {
    let row = rule30InitialRow(keyword, RULE30_WIDTH);
    for (let g = 0; g < startGeneration; g++) row = rule30Step(row);
    const center = Math.floor(RULE30_WIDTH / 2);
    let out = '';
    for (let i = 0; i < length; i++) {
      let v = 0;
      for (let b = 0; b < 5; b++) { row = rule30Step(row); v = (v << 1) | row[center]; }
      out += numLetter(v % 26);
    }
    return out;
  }
  register({
    id: 'rule30_running_key',
    label: 'Cellular Automaton Running Key (Rule 30)',
    fields: [
      { name: 'keyword', label: 'Keyword (seeds the automaton\'s starting row)', type: 'text', placeholder: 'e.g. WOLFRAM' },
      { name: 'startGeneration', label: 'Warm-up generations to run before reading the keystream', type: 'number', min: 0 },
    ],
    randomKey() {
      const keyword = pickDictionaryWord(5, 9);
      const startGeneration = randInt(0, 500);
      return { key: { keyword, startGeneration }, values: { keyword, startGeneration: String(startGeneration) } };
    },
    keyFromValues(values) {
      const keyword = onlyLetters(values.keyword);
      validateLength(keyword, 'Keyword');
      const startGeneration = parseInt(values.startGeneration, 10);
      if (!Number.isInteger(startGeneration) || startGeneration < 0) throw new Error('Warm-up generations must be a non-negative integer.');
      return { keyword, startGeneration };
    },
    keyInfo(key) { return `keyword=${key.keyword} start=${key.startGeneration}`; },
    encrypt(pt, key) { return runningKeyStraightEncrypt(pt, { keyText: rule30KeyStream(key.keyword, key.startGeneration, pt.length) }); },
    decrypt(ct, key) { return runningKeyStraightDecrypt(ct, { keyText: rule30KeyStream(key.keyword, key.startGeneration, ct.length) }); },
  });

  // ---------------------------------------------------------------------
  // Rail fence
  // ---------------------------------------------------------------------
  register({
    id: 'rail_fence',
    label: 'Rail Fence',
    fields: [{ name: 'rails', label: 'Number of rails', type: 'number', min: 2, max: 12 }],
    randomKey() {
      const rails = randInt(3, 6);
      return { key: { rails }, values: { rails: String(rails) } };
    },
    keyFromValues(values) {
      const rails = parseInt(values.rails, 10);
      if (!Number.isInteger(rails) || rails < 2) throw new Error('Number of rails must be an integer >= 2.');
      return { rails };
    },
    keyInfo(key) { return `rails=${key.rails}`; },
    encrypt(pt, key) {
      const rails = Math.min(key.rails, Math.max(2, pt.length));
      const rows = Array.from({ length: rails }, () => []);
      let row = 0, dir = 1;
      for (const ch of pt) {
        rows[row].push(ch);
        if (rails > 1) {
          if (row === 0) dir = 1; else if (row === rails - 1) dir = -1;
          row += dir;
        }
      }
      return rows.map((r) => r.join('')).join('');
    },
    decrypt(ct, key) {
      const rails = Math.min(key.rails, Math.max(2, ct.length));
      const n = ct.length;
      const pattern = [];
      let row = 0, dir = 1;
      for (let i = 0; i < n; i++) {
        pattern.push(row);
        if (rails > 1) {
          if (row === 0) dir = 1; else if (row === rails - 1) dir = -1;
          row += dir;
        }
      }
      const counts = new Array(rails).fill(0);
      pattern.forEach((r) => counts[r]++);
      const rowsText = [];
      let pos = 0;
      for (let r = 0; r < rails; r++) { rowsText.push(ct.substr(pos, counts[r]).split('')); pos += counts[r]; }
      const rowPos = new Array(rails).fill(0);
      let out = '';
      for (let i = 0; i < n; i++) { const r = pattern[i]; out += rowsText[r][rowPos[r]++]; }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Scytale (equivalent to an unkeyed columnar transposition: natural
  // ascending column order, no keyword scrambling)
  // ---------------------------------------------------------------------
  register({
    id: 'scytale',
    label: 'Scytale',
    fields: [{ name: 'faces', label: 'Number of faces (columns)', type: 'number', min: 2, max: 20 }],
    randomKey() {
      const faces = randInt(3, 8);
      return { key: { faces }, values: { faces: String(faces) } };
    },
    keyFromValues(values) {
      const faces = parseInt(values.faces, 10);
      if (!Number.isInteger(faces) || faces < 2) throw new Error('Number of faces must be an integer >= 2.');
      return { faces };
    },
    keyInfo(key) { return `faces=${key.faces}`; },
    encrypt(pt, key) { return columnarEncryptRaw(pt, rangeArray(key.faces)); },
    decrypt(ct, key) { return columnarDecryptRaw(ct, rangeArray(key.faces)); },
  });

  function rangeArray(n) { return Array.from({ length: n }, (_, i) => i); }

  // ---------------------------------------------------------------------
  // Columnar transposition core (irregular grid, no padding). `order` is an
  // array of 0-based column indices (original left-to-right position) listed
  // in the order they should be read off.
  // ---------------------------------------------------------------------
  function columnarEncryptRaw(pt, order) {
    const k = order.length;
    const n = pt.length;
    const numRows = Math.ceil(n / k);
    const longCols = n % k === 0 ? k : n % k; // first `longCols` columns (by original position) have numRows letters
    const colLen = (col) => (col < longCols ? numRows : numRows - 1);
    const grid = Array.from({ length: k }, () => []);
    let pos = 0;
    for (let r = 0; r < numRows; r++) {
      for (let c = 0; c < k; c++) {
        if (r < colLen(c)) grid[c].push(pt[pos++]);
      }
    }
    return order.map((c) => grid[c].join('')).join('');
  }

  function columnarDecryptRaw(ct, order) {
    const k = order.length;
    const n = ct.length;
    const numRows = Math.ceil(n / k);
    const longCols = n % k === 0 ? k : n % k;
    const colLen = (col) => (col < longCols ? numRows : numRows - 1);
    const grid = new Array(k);
    let pos = 0;
    for (const c of order) {
      const len = colLen(c);
      grid[c] = ct.substr(pos, len).split('');
      pos += len;
    }
    let out = '';
    for (let r = 0; r < numRows; r++) {
      for (let c = 0; c < k; c++) {
        if (r < colLen(c)) out += grid[c][r];
      }
    }
    return out;
  }

  function orderFromRanks(rank) {
    // rank[col] = 0-based read order -> produce array of column indices sorted by rank
    return rank.map((r, col) => [r, col]).sort((a, b) => a[0] - b[0]).map((p) => p[1]);
  }

  register({
    id: 'columnar_transposition',
    label: 'Columnar Transposition',
    fields: [{ name: 'keyword', label: 'Keyword (letters must be distinct)', type: 'text', placeholder: 'e.g. ZEBRAS' }],
    randomKey() {
      const keyword = pickDistinctLetterWord(5, 9);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      const k = onlyLetters(values.keyword);
      validateLength(k, 'Keyword');
      if (new Set(k).size !== k.length) throw new Error('Columnar transposition keyword letters must be distinct.');
      return { keyword: k };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    encrypt(pt, key) { return columnarEncryptRaw(pt, orderFromRanks(keywordColumnRanks(key.keyword))); },
    decrypt(ct, key) { return columnarDecryptRaw(ct, orderFromRanks(keywordColumnRanks(key.keyword))); },
  });

  register({
    id: 'double_columnar_transposition',
    label: 'Double Columnar Transposition',
    fields: [
      { name: 'keyword1', label: 'Keyword 1 (letters must be distinct)', type: 'text', placeholder: 'e.g. ZEBRAS' },
      { name: 'keyword2', label: 'Keyword 2 (letters must be distinct)', type: 'text', placeholder: 'e.g. CIPHER' },
    ],
    randomKey() {
      const [keyword1, keyword2] = pickDistinctLetterWordPair();
      return { key: { keyword1, keyword2 }, values: { keyword1, keyword2 } };
    },
    keyFromValues(values) {
      const k1 = onlyLetters(values.keyword1);
      const k2 = onlyLetters(values.keyword2);
      validateLength(k1, 'Keyword 1');
      validateLength(k2, 'Keyword 2');
      if (new Set(k1).size !== k1.length) throw new Error('Keyword 1 letters must be distinct.');
      if (new Set(k2).size !== k2.length) throw new Error('Keyword 2 letters must be distinct.');
      return { keyword1: k1, keyword2: k2 };
    },
    keyInfo(key) { return `keyword1=${key.keyword1} keyword2=${key.keyword2}`; },
    encrypt(pt, key) {
      const step1 = columnarEncryptRaw(pt, orderFromRanks(keywordColumnRanks(key.keyword1)));
      return columnarEncryptRaw(step1, orderFromRanks(keywordColumnRanks(key.keyword2)));
    },
    decrypt(ct, key) {
      const step1 = columnarDecryptRaw(ct, orderFromRanks(keywordColumnRanks(key.keyword2)));
      return columnarDecryptRaw(step1, orderFromRanks(keywordColumnRanks(key.keyword1)));
    },
  });

  function pickDistinctLetterWord(minLen, maxLen) {
    for (let tries = 0; tries < 300; tries++) {
      const w = pickDictionaryWord(minLen, maxLen);
      if (new Set(w).size === w.length) return w;
    }
    return keyedAlphabet26(pickDictionaryWord(minLen, maxLen)).slice(0, minLen);
  }
  function pickDistinctLetterWordPair() {
    const w1 = pickDistinctLetterWord(5, 9);
    let w2 = pickDistinctLetterWord(5, 9);
    let tries = 0;
    while (w2 === w1 && tries < 30) { w2 = pickDistinctLetterWord(5, 9); tries++; }
    return [w1, w2];
  }

  // ---------------------------------------------------------------------
  // Myszkowski transposition (columnar transposition whose keyword may
  // repeat letters; columns sharing a rank are read together, row by row).
  // ---------------------------------------------------------------------
  register({
    id: 'myszkowski',
    label: 'Myszkowski Transposition',
    fields: [{ name: 'keyword', label: 'Keyword (repeated letters allowed)', type: 'text', placeholder: 'e.g. TOMATO' }],
    randomKey() {
      const keyword = pickDictionaryWord(5, 9);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      const k = onlyLetters(values.keyword);
      validateLength(k, 'Keyword');
      return { keyword: k };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    encrypt(pt, key) {
      const letters = key.keyword.split('');
      const k = letters.length;
      const n = pt.length;
      const numRows = Math.ceil(n / k);
      const longCols = n % k === 0 ? k : n % k;
      const colLen = (col) => (col < longCols ? numRows : numRows - 1);
      const grid = Array.from({ length: k }, () => []);
      let pos = 0;
      for (let r = 0; r < numRows; r++) {
        for (let c = 0; c < k; c++) if (r < colLen(c)) grid[c].push(pt[pos++]);
      }
      const uniqueSorted = Array.from(new Set(letters)).sort();
      let out = '';
      for (const letterVal of uniqueSorted) {
        const cols = letters.map((ch, i) => (ch === letterVal ? i : -1)).filter((i) => i >= 0);
        const rows = Math.max(...cols.map(colLen));
        for (let r = 0; r < rows; r++) {
          for (const c of cols) if (r < colLen(c)) out += grid[c][r];
        }
      }
      return out;
    },
    decrypt(ct, key) {
      const letters = key.keyword.split('');
      const k = letters.length;
      const n = ct.length;
      const numRows = Math.ceil(n / k);
      const longCols = n % k === 0 ? k : n % k;
      const colLen = (col) => (col < longCols ? numRows : numRows - 1);
      const uniqueSorted = Array.from(new Set(letters)).sort();
      const grid = new Array(k);
      let pos = 0;
      for (const letterVal of uniqueSorted) {
        const cols = letters.map((ch, i) => (ch === letterVal ? i : -1)).filter((i) => i >= 0);
        const rows = Math.max(...cols.map(colLen));
        const bufs = {}; cols.forEach((c) => { bufs[c] = []; });
        for (let r = 0; r < rows; r++) {
          for (const c of cols) if (r < colLen(c)) bufs[c].push(ct[pos++]);
        }
        cols.forEach((c) => { grid[c] = bufs[c]; });
      }
      let out = '';
      for (let r = 0; r < numRows; r++) {
        for (let c = 0; c < k; c++) if (r < colLen(c)) out += grid[c][r];
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Periodic transposition - the "skip cipher" / interval route
  // transposition popularly described as the way to solve Kryptos K3:
  // "count off every 192nd letter." Read the plaintext starting at
  // position 0, jumping `interval` letters at a time (wrapping around
  // with mod); when that walk returns to its own starting point (a
  // "cycle" - this happens before covering every letter whenever
  // interval and the text length share a common factor > 1), the next
  // cycle starts at the lowest position not yet visited, and so on until
  // every letter has been read exactly once. Concatenating the cycles in
  // the order they're started produces the ciphertext; decrypting undoes
  // the same walk, placing each ciphertext letter back at the plaintext
  // position the walk visited.
  //
  // NOTE ON K3: this is a real, generally-useful transposition technique
  // in its own right, and is exhaustively verified (see
  // scripts/test_ciphers.js) to round-trip correctly for any interval and
  // text length. It is *not*, however, a literal reconstruction of K3's
  // actual mechanism - no interval/starting-offset combination under this
  // (or the equivalent "counting-out" / Josephus-style) definition
  // reproduces the real K3 ciphertext letter-for-letter; that exact
  // mechanism is the double grid-rotation procedure implemented below as
  // "Transposition: Inscription+Rotation". The "192nd letter" description
  // is a widely-repeated approximate/folk description of that same
  // procedure (336 = 42x8 = 14x24, and 4x48 = 192, connecting it to the
  // grid dimensions) rather than an independently exact algorithm.
  // ---------------------------------------------------------------------
  function periodicOrder(n, interval) {
    const stride = mod(interval, n);
    const order = new Array(n);
    const visited = new Array(n).fill(false);
    let oi = 0;
    for (let s = 0; s < n; s++) {
      if (visited[s]) continue;
      let p = s;
      do {
        order[oi++] = p;
        visited[p] = true;
        p = (p + stride) % n;
      } while (p !== s);
    }
    return order;
  }

  register({
    id: 'periodic_transposition',
    label: 'Transposition: Periodic',
    fields: [
      { name: 'interval', label: 'Interval (reads every Nth letter, wrapping, to build the ciphertext)', type: 'number', min: 2, max: 100000 },
    ],
    randomKey(opts) {
      const ptLength = (opts && opts.ptLength) || 97;
      const interval = randInt(2, Math.max(2, ptLength - 1));
      return { key: { interval }, values: { interval: String(interval) } };
    },
    keyFromValues(values) {
      const interval = parseInt(values.interval, 10);
      if (!Number.isInteger(interval) || interval < 2) throw new Error('Interval must be an integer >= 2.');
      return { interval };
    },
    keyInfo(key) { return `interval=${key.interval}`; },
    encrypt(pt, key) {
      if (!pt.length) return '';
      const order = periodicOrder(pt.length, key.interval);
      return order.map((i) => pt[i]).join('');
    },
    decrypt(ct, key) {
      if (!ct.length) return '';
      const order = periodicOrder(ct.length, key.interval);
      const out = new Array(ct.length);
      order.forEach((origIdx, k) => { out[origIdx] = ct[k]; });
      return out.join('');
    },
  });

  // ---------------------------------------------------------------------
  // Inscription + Rotation transposition - the actual, exact mechanism
  // Kryptos K3 uses. The plaintext is written into a grid (column by
  // column), that grid is rotated 90/180/270 degrees clockwise or
  // counterclockwise, the rotated grid's letters (again read off column
  // by column) are inscribed into a second grid of different dimensions,
  // which is itself rotated - reading the final grid off (column by
  // column, once more) produces the ciphertext.
  //
  // K3 specifically: a 42x8 grid rotated 90 clockwise (giving 8x42),
  // inscribed into a 14x24 grid, then rotated 90 clockwise again (giving
  // 24x14) - verified letter-for-letter against the real K3
  // plaintext/ciphertext in scripts/test_ciphers.js. Both grid sizes and
  // both rotations are configurable here, so the same engine covers any
  // similar double-grid route transposition, not just K3's own numbers.
  // ---------------------------------------------------------------------
  function fillGridColMajor(text, rows, cols) {
    const g = Array.from({ length: rows }, () => new Array(cols));
    let i = 0;
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) g[r][c] = text[i++];
    return g;
  }
  function readGridColMajor(g) {
    const rows = g.length, cols = g[0].length;
    let out = '';
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) out += g[r][c];
    return out;
  }
  function rotateGrid90CW(g) {
    const rows = g.length, cols = g[0].length;
    const out = Array.from({ length: cols }, () => new Array(rows));
    for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) out[c][rows - 1 - r] = g[r][c];
    return out;
  }
  function rotateGrid90CCW(g) {
    const rows = g.length, cols = g[0].length;
    const out = Array.from({ length: cols }, () => new Array(rows));
    for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) out[cols - 1 - c][r] = g[r][c];
    return out;
  }
  function rotatedGridDims(rows, cols, spec) {
    return spec.deg === 180 ? { rows, cols } : { rows: cols, cols: rows };
  }
  function applyRotationSpec(g, spec) {
    const times = spec.deg / 90;
    let out = g;
    for (let i = 0; i < times; i++) out = spec.dir === 'CW' ? rotateGrid90CW(out) : rotateGrid90CCW(out);
    return out;
  }
  function invertRotationSpec(spec) { return { dir: spec.dir, deg: 360 - spec.deg }; }
  function rotationSpecToString(spec) { return `${spec.dir}${spec.deg}`; }
  function parseRotationSpec(raw) {
    const s = (raw || '').trim().toUpperCase();
    const m = /^(CCW|CW)(90|180|270)$/.exec(s);
    if (!m) throw new Error('Rotation must be one of CW90, CW180, CW270, CCW90, CCW180, or CCW270.');
    return { dir: m[1], deg: parseInt(m[2], 10) };
  }
  function divisorPairs(n) {
    const pairs = [];
    for (let r = 1; r <= n; r++) if (n % r === 0) pairs.push([r, n / r]);
    return pairs;
  }
  function pickGridDims(n) {
    const pairs = divisorPairs(n);
    const nonTrivial = pairs.filter(([r, c]) => r > 1 && c > 1);
    return randChoice(nonTrivial.length ? nonTrivial : pairs);
  }
  const ROTATION_CHOICES = [
    { dir: 'CW', deg: 90 }, { dir: 'CW', deg: 180 }, { dir: 'CW', deg: 270 },
    { dir: 'CCW', deg: 90 }, { dir: 'CCW', deg: 180 }, { dir: 'CCW', deg: 270 },
  ];

  register({
    id: 'inscription_rotation_transposition',
    label: 'Transposition: Inscription+Rotation',
    fields: [
      { name: 'rows1', label: 'First grid rows', type: 'number', min: 1, max: 500 },
      { name: 'cols1', label: 'First grid columns', type: 'number', min: 1, max: 500 },
      { name: 'rotation1', label: 'Rotation after first grid (CW90, CW180, CW270, CCW90, CCW180, or CCW270)', type: 'text', placeholder: 'e.g. CW90' },
      { name: 'rows2', label: 'Second grid rows (the rotated first grid is inscribed into this grid)', type: 'number', min: 1, max: 500 },
      { name: 'cols2', label: 'Second grid columns', type: 'number', min: 1, max: 500 },
      { name: 'rotation2', label: 'Rotation after second grid (CW90, CW180, CW270, CCW90, CCW180, or CCW270)', type: 'text', placeholder: 'e.g. CW90' },
    ],
    randomKey(opts) {
      const ptLength = (opts && opts.ptLength) || 97;
      const [rows1, cols1] = pickGridDims(ptLength);
      const [rows2, cols2] = pickGridDims(ptLength);
      const rotation1 = randChoice(ROTATION_CHOICES);
      const rotation2 = randChoice(ROTATION_CHOICES);
      const key = { rows1, cols1, rotation1, rows2, cols2, rotation2 };
      const values = {
        rows1: String(rows1), cols1: String(cols1), rotation1: rotationSpecToString(rotation1),
        rows2: String(rows2), cols2: String(cols2), rotation2: rotationSpecToString(rotation2),
      };
      return { key, values };
    },
    keyFromValues(values) {
      const rows1 = parseInt(values.rows1, 10);
      const cols1 = parseInt(values.cols1, 10);
      const rows2 = parseInt(values.rows2, 10);
      const cols2 = parseInt(values.cols2, 10);
      for (const [v, name] of [[rows1, 'First grid rows'], [cols1, 'First grid columns'], [rows2, 'Second grid rows'], [cols2, 'Second grid columns']]) {
        if (!Number.isInteger(v) || v < 1) throw new Error(`${name} must be a positive integer.`);
      }
      if (rows1 * cols1 !== rows2 * cols2) {
        throw new Error(`First grid (${rows1}x${cols1} = ${rows1 * cols1} letters) and second grid (${rows2}x${cols2} = ${rows2 * cols2} letters) must hold the same number of letters.`);
      }
      const rotation1 = parseRotationSpec(values.rotation1);
      const rotation2 = parseRotationSpec(values.rotation2);
      return { rows1, cols1, rotation1, rows2, cols2, rotation2 };
    },
    keyInfo(key) {
      return `grid1=${key.rows1}x${key.cols1} rot1=${rotationSpecToString(key.rotation1)} grid2=${key.rows2}x${key.cols2} rot2=${rotationSpecToString(key.rotation2)}`;
    },
    encrypt(pt, key) {
      const n = pt.length;
      if (key.rows1 * key.cols1 !== n) {
        throw new Error(`First grid is ${key.rows1}x${key.cols1} (${key.rows1 * key.cols1} letters) but the plaintext is ${n} letters long - they must match exactly.`);
      }
      const g1 = fillGridColMajor(pt, key.rows1, key.cols1);
      const g2 = applyRotationSpec(g1, key.rotation1);
      const mid = readGridColMajor(g2);
      const g3 = fillGridColMajor(mid, key.rows2, key.cols2);
      const g4 = applyRotationSpec(g3, key.rotation2);
      return readGridColMajor(g4);
    },
    decrypt(ct, key) {
      const n = ct.length;
      if (key.rows2 * key.cols2 !== n) {
        throw new Error(`Second grid is ${key.rows2}x${key.cols2} (${key.rows2 * key.cols2} letters) but the ciphertext is ${n} letters long - they must match exactly.`);
      }
      const dims4 = rotatedGridDims(key.rows2, key.cols2, key.rotation2);
      const g4 = fillGridColMajor(ct, dims4.rows, dims4.cols);
      const g3 = applyRotationSpec(g4, invertRotationSpec(key.rotation2));
      const mid = readGridColMajor(g3);
      const dims2 = rotatedGridDims(key.rows1, key.cols1, key.rotation1);
      const g2 = fillGridColMajor(mid, dims2.rows, dims2.cols);
      const g1 = applyRotationSpec(g2, invertRotationSpec(key.rotation1));
      return readGridColMajor(g1);
    },
  });

  // ---------------------------------------------------------------------
  // Running Key + Transposition / Transposition + Running Key
  //
  // Two-layer ciphers: a Running Key encryption plus a transposition step,
  // applied before or after. The transposition step can be either "simple
  // periodic" (an explicit numeric column-read order, entered as a
  // comma-separated permutation like "3,1,4,2") or ordinary keyword-based
  // columnar transposition - both reduce to the same columnar transposition
  // core (columnarEncryptRaw/columnarDecryptRaw above), just with a
  // different source for the column read order. Which one the user meant is
  // auto-detected from the transposition key field: digits -> periodic,
  // letters -> columnar.
  // ---------------------------------------------------------------------
  function parseTranspositionKey(raw) {
    const trimmed = (raw || '').trim();
    if (!trimmed) throw new Error('Transposition key must not be empty.');
    if (/^[0-9]+([,\s]+[0-9]+)*$/.test(trimmed)) {
      const nums = trimmed.split(/[,\s]+/).map((v) => parseInt(v, 10));
      const period = nums.length;
      if (period < 2) throw new Error('Simple periodic transposition needs at least 2 columns.');
      const sorted = nums.slice().sort((a, b) => a - b);
      for (let i = 0; i < period; i++) {
        if (sorted[i] !== i + 1) throw new Error('Simple periodic transposition key must be a permutation of 1..N (e.g. 3,1,4,2).');
      }
      return { mode: 'periodic', period, rank: nums.map((v) => v - 1), display: nums.join(',') };
    }
    const letters = onlyLetters(trimmed);
    if (letters.length < 2) throw new Error('Columnar transposition keyword must have at least 2 letters (or use a numeric permutation like 3,1,4,2 for simple periodic transposition).');
    if (new Set(letters).size !== letters.length) throw new Error('Columnar transposition keyword letters must be distinct (or use a numeric permutation like 3,1,4,2 for simple periodic transposition).');
    return { mode: 'columnar', keyword: letters, display: letters };
  }

  function transpositionOrder(t) {
    return t.mode === 'periodic' ? orderFromRanks(t.rank) : orderFromRanks(keywordColumnRanks(t.keyword));
  }

  function transpositionKeyInfo(t) {
    return t.mode === 'periodic' ? `periodic(${t.period})=${t.display}` : `columnar=${t.display}`;
  }

  function randomTranspositionKey() {
    if (randChoice([true, false])) {
      const period = randInt(4, 8);
      const perm = shuffled(Array.from({ length: period }, (_, i) => i + 1));
      return { mode: 'periodic', period, rank: perm.map((v) => v - 1), display: perm.join(',') };
    }
    const keyword = pickDistinctLetterWord(5, 9);
    return { mode: 'columnar', keyword, display: keyword };
  }

  function randomRunningKeyTranspositionKey(opts) {
    const rk = runningKeyStraightRandomKey(opts);
    const transposition = randomTranspositionKey();
    return {
      key: { runningKey: rk.key, transposition },
      values: { keyText: rk.values.keyText, transKey: transposition.display },
    };
  }

  const TRANS_KEY_FIELD = {
    name: 'transKey',
    label: 'Transposition key (keyword for columnar, or a comma-separated permutation like 3,1,4,2 for simple periodic)',
    type: 'text',
    placeholder: 'e.g. ZEBRAS or 3,1,4,2',
  };
  const RUNNING_KEY_TEXT_FIELD = {
    name: 'keyText',
    label: 'Running key text (letters only, at least as long as the plaintext)',
    type: 'textarea',
    placeholder: 'a long passage of key text...',
  };

  register({
    id: 'running_key_transposition',
    label: 'Running Key + Transposition',
    fields: [RUNNING_KEY_TEXT_FIELD, TRANS_KEY_FIELD],
    randomKey(opts) { return randomRunningKeyTranspositionKey(opts); },
    keyFromValues(values) {
      const runningKey = runningKeyStraightKeyFromValues({ keyText: values.keyText });
      const transposition = parseTranspositionKey(values.transKey);
      return { runningKey, transposition };
    },
    keyInfo(key) {
      return `${runningKeyStraightKeyInfo(key.runningKey)} transposition=${transpositionKeyInfo(key.transposition)}`;
    },
    // Running key first, then transpose the result.
    encrypt(pt, key) {
      const innerCt = runningKeyStraightEncrypt(pt, key.runningKey);
      return columnarEncryptRaw(innerCt, transpositionOrder(key.transposition));
    },
    decrypt(ct, key) {
      const innerCt = columnarDecryptRaw(ct, transpositionOrder(key.transposition));
      return runningKeyStraightDecrypt(innerCt, key.runningKey);
    },
  });

  register({
    id: 'transposition_running_key',
    label: 'Transposition + Running Key',
    fields: [TRANS_KEY_FIELD, RUNNING_KEY_TEXT_FIELD],
    randomKey(opts) { return randomRunningKeyTranspositionKey(opts); },
    keyFromValues(values) {
      const transposition = parseTranspositionKey(values.transKey);
      const runningKey = runningKeyStraightKeyFromValues({ keyText: values.keyText });
      return { transposition, runningKey };
    },
    keyInfo(key) {
      return `transposition=${transpositionKeyInfo(key.transposition)} ${runningKeyStraightKeyInfo(key.runningKey)}`;
    },
    // Transpose first, then apply the running key to the transposed text.
    encrypt(pt, key) {
      const transposed = columnarEncryptRaw(pt, transpositionOrder(key.transposition));
      return runningKeyStraightEncrypt(transposed, key.runningKey);
    },
    decrypt(ct, key) {
      const transposed = runningKeyStraightDecrypt(ct, key.runningKey);
      return columnarDecryptRaw(transposed, transpositionOrder(key.transposition));
    },
  });

  // ---------------------------------------------------------------------
  // ADFGX / ADFGVX
  // ---------------------------------------------------------------------
  function buildPolybiusSquare(keyword, symbols, size) {
    const seq = keyedSymbolSequence(keyword, symbols);
    const grid = [];
    for (let r = 0; r < size; r++) grid.push(seq.slice(r * size, r * size + size));
    const lookup = {};
    for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) lookup[grid[r][c]] = [r, c];
    return { grid, lookup };
  }

  function adfgxLikeEncrypt(pt, squareKeyword, transKeyword, labels, symbols) {
    const size = labels.length;
    const { lookup } = buildPolybiusSquare(squareKeyword, symbols, size);
    let coordStr = '';
    for (let ch of pt) {
      if (ch === 'J' && !symbols.includes('J')) ch = 'I';
      const [r, c] = lookup[ch];
      coordStr += labels[r] + labels[c];
    }
    return columnarEncryptRaw(coordStr, orderFromRanks(keywordColumnRanks(transKeyword)));
  }

  function adfgxLikeDecrypt(ct, squareKeyword, transKeyword, labels, symbols) {
    const size = labels.length;
    const { grid } = buildPolybiusSquare(squareKeyword, symbols, size);
    const coordStr = columnarDecryptRaw(ct, orderFromRanks(keywordColumnRanks(transKeyword)));
    const labelIndex = {}; labels.forEach((l, i) => { labelIndex[l] = i; });
    let out = '';
    for (let i = 0; i + 1 < coordStr.length + 1 && i + 1 <= coordStr.length; i += 2) {
      const r = labelIndex[coordStr[i]];
      const c = labelIndex[coordStr[i + 1]];
      out += grid[r][c];
    }
    return out;
  }

  register({
    id: 'adfgx',
    label: 'ADFGX',
    fields: [
      { name: 'squareKeyword', label: 'Polybius square keyword', type: 'text', placeholder: 'e.g. KRYPTOS' },
      { name: 'transKeyword', label: 'Transposition keyword (letters must be distinct)', type: 'text', placeholder: 'e.g. GERMAN' },
    ],
    randomKey() {
      const squareKeyword = pickDictionaryWord(5, 9);
      const transKeyword = pickDistinctLetterWord(6, 10);
      return { key: { squareKeyword, transKeyword }, values: { squareKeyword, transKeyword } };
    },
    keyFromValues(values) {
      const squareKeyword = onlyLetters(values.squareKeyword);
      const transKeyword = onlyLetters(values.transKeyword);
      validateLength(squareKeyword, 'Polybius square keyword');
      validateLength(transKeyword, 'Transposition keyword');
      if (new Set(transKeyword).size !== transKeyword.length) throw new Error('Transposition keyword letters must be distinct.');
      return { squareKeyword, transKeyword };
    },
    keyInfo(key) { return `square=${key.squareKeyword} transposition=${key.transKeyword}`; },
    encrypt(pt, key) {
      const symbols = keyedSymbolSequence('', ALPHABET.replace('J', '')); // 25 letters, I/J merged
      return adfgxLikeEncrypt(pt.replace(/J/g, 'I'), key.squareKeyword, key.transKeyword, ['A', 'D', 'F', 'G', 'X'], symbols);
    },
    decrypt(ct, key) {
      const symbols = keyedSymbolSequence('', ALPHABET.replace('J', ''));
      return adfgxLikeDecrypt(ct, key.squareKeyword, key.transKeyword, ['A', 'D', 'F', 'G', 'X'], symbols);
    },
  });

  register({
    id: 'adfgvx',
    label: 'ADFGVX',
    fields: [
      { name: 'squareKeyword', label: 'Polybius square keyword', type: 'text', placeholder: 'e.g. KRYPTOS' },
      { name: 'transKeyword', label: 'Transposition keyword (letters must be distinct)', type: 'text', placeholder: 'e.g. GERMAN' },
    ],
    randomKey() {
      const squareKeyword = pickDictionaryWord(5, 9);
      const transKeyword = pickDistinctLetterWord(6, 10);
      return { key: { squareKeyword, transKeyword }, values: { squareKeyword, transKeyword } };
    },
    keyFromValues(values) {
      const squareKeyword = onlyLetters(values.squareKeyword);
      const transKeyword = onlyLetters(values.transKeyword);
      validateLength(squareKeyword, 'Polybius square keyword');
      validateLength(transKeyword, 'Transposition keyword');
      if (new Set(transKeyword).size !== transKeyword.length) throw new Error('Transposition keyword letters must be distinct.');
      return { squareKeyword, transKeyword };
    },
    keyInfo(key) { return `square=${key.squareKeyword} transposition=${key.transKeyword}`; },
    encrypt(pt, key) {
      const symbols = keyedSymbolSequence('', ALPHABET + '0123456789'); // 36 symbols
      return adfgxLikeEncrypt(pt, key.squareKeyword, key.transKeyword, ['A', 'D', 'F', 'G', 'V', 'X'], symbols);
    },
    decrypt(ct, key) {
      const symbols = keyedSymbolSequence('', ALPHABET + '0123456789');
      return adfgxLikeDecrypt(ct, key.squareKeyword, key.transKeyword, ['A', 'D', 'F', 'G', 'V', 'X'], symbols);
    },
  });

  // ---------------------------------------------------------------------
  // Bifid
  // ---------------------------------------------------------------------
  register({
    id: 'bifid',
    label: 'Bifid',
    fields: [
      { name: 'keyword', label: 'Polybius square keyword', type: 'text', placeholder: 'e.g. MONARCHY' },
      { name: 'period', label: 'Period (block size, 0 = whole message)', type: 'number', min: 0, max: 40 },
    ],
    randomKey(opts) {
      const keyword = pickDictionaryWord(5, 9);
      const ptLen = (opts && opts.ptLength) || 97;
      const period = randChoice([0, 5, 6, 7, 8, 10, 12]);
      return { key: { keyword, period }, values: { keyword, period: String(period) } };
    },
    keyFromValues(values) {
      const keyword = onlyLetters(values.keyword);
      validateLength(keyword, 'Polybius square keyword');
      const period = parseInt(values.period, 10) || 0;
      return { keyword, period };
    },
    keyInfo(key) { return `keyword=${key.keyword} period=${key.period || 'whole message'}`; },
    encrypt(pt, key) {
      const symbols = keyedSymbolSequence('', ALPHABET.replace('J', ''));
      const { lookup, grid } = buildPolybiusSquare(key.keyword, symbols, 5);
      const period = key.period > 0 ? key.period : pt.length;
      let out = '';
      for (let start = 0; start < pt.length; start += period) {
        const block = pt.slice(start, start + period).replace(/J/g, 'I');
        const rows = [], cols = [];
        for (const ch of block) { const [r, c] = lookup[ch]; rows.push(r); cols.push(c); }
        const seq = rows.concat(cols);
        for (let i = 0; i < block.length; i++) out += grid[seq[2 * i]][seq[2 * i + 1]];
      }
      return out;
    },
    decrypt(ct, key) {
      const symbols = keyedSymbolSequence('', ALPHABET.replace('J', ''));
      const { lookup, grid } = buildPolybiusSquare(key.keyword, symbols, 5);
      const period = key.period > 0 ? key.period : ct.length;
      let out = '';
      for (let start = 0; start < ct.length; start += period) {
        const block = ct.slice(start, start + period);
        const seq = [];
        for (const ch of block) { const [r, c] = lookup[ch]; seq.push(r, c); }
        const rows = seq.slice(0, block.length);
        const cols = seq.slice(block.length);
        for (let i = 0; i < block.length; i++) out += grid[rows[i]][cols[i]];
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Trifid (3x3x3 cube; 27th symbol '#' pads the unused cell and may
  // legitimately appear in ciphertext, as in the classical cipher)
  // ---------------------------------------------------------------------
  const TRIFID_FILLER = '#';
  function buildTrifidCube(keyword) {
    const symbols = keyedSymbolSequence(keyword, ALPHABET + TRIFID_FILLER);
    const cube = []; // cube[layer][row][col]
    const lookup = {};
    let idx = 0;
    for (let l = 0; l < 3; l++) {
      const layer = [];
      for (let r = 0; r < 3; r++) {
        const row = [];
        for (let c = 0; c < 3; c++) { const ch = symbols[idx++]; row.push(ch); lookup[ch] = [l, r, c]; }
        layer.push(row);
      }
      cube.push(layer);
    }
    return { cube, lookup };
  }

  register({
    id: 'trifid',
    label: 'Trifid',
    fields: [
      { name: 'keyword', label: 'Cube keyword', type: 'text', placeholder: 'e.g. FELIX' },
      { name: 'period', label: 'Period (block size, 0 = whole message)', type: 'number', min: 0, max: 40 },
    ],
    randomKey() {
      const keyword = pickDictionaryWord(5, 9);
      const period = randChoice([0, 5, 7, 8, 10, 12]);
      return { key: { keyword, period }, values: { keyword, period: String(period) } };
    },
    keyFromValues(values) {
      const keyword = onlyLetters(values.keyword);
      validateLength(keyword, 'Cube keyword');
      const period = parseInt(values.period, 10) || 0;
      return { keyword, period };
    },
    keyInfo(key) { return `keyword=${key.keyword} period=${key.period || 'whole message'}`; },
    encrypt(pt, key) {
      const { cube, lookup } = buildTrifidCube(key.keyword);
      const period = key.period > 0 ? key.period : pt.length;
      let out = '';
      for (let start = 0; start < pt.length; start += period) {
        const block = pt.slice(start, start + period);
        const layers = [], rows = [], cols = [];
        for (const ch of block) { const [l, r, c] = lookup[ch]; layers.push(l); rows.push(r); cols.push(c); }
        const seq = layers.concat(rows, cols);
        for (let i = 0; i < block.length; i++) out += cube[seq[3 * i]][seq[3 * i + 1]][seq[3 * i + 2]];
      }
      return out;
    },
    decrypt(ct, key) {
      const { cube, lookup } = buildTrifidCube(key.keyword);
      const period = key.period > 0 ? key.period : ct.length;
      let out = '';
      for (let start = 0; start < ct.length; start += period) {
        const block = ct.slice(start, start + period);
        const seq = [];
        for (const ch of block) { const [l, r, c] = lookup[ch]; seq.push(l, r, c); }
        const layers = seq.slice(0, block.length);
        const rows = seq.slice(block.length, 2 * block.length);
        const cols = seq.slice(2 * block.length);
        for (let i = 0; i < block.length; i++) out += cube[layers[i]][rows[i]][cols[i]];
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Playfair
  // ---------------------------------------------------------------------
  function buildPlayfairGrid(keyword) {
    const seq = keyedSymbolSequence(keyword, ALPHABET.replace('J', ''));
    const grid = [];
    for (let r = 0; r < 5; r++) grid.push(seq.slice(r * 5, r * 5 + 5));
    const pos = {};
    for (let r = 0; r < 5; r++) for (let c = 0; c < 5; c++) pos[grid[r][c]] = [r, c];
    return { grid, pos };
  }

  function playfairDigraphs(pt) {
    const letters = pt.replace(/J/g, 'I').split('');
    const digraphs = [];
    let i = 0;
    while (i < letters.length) {
      const a = letters[i];
      let b = letters[i + 1];
      if (b === undefined) { digraphs.push([a, a === 'X' ? 'Q' : 'X']); i += 1; }
      else if (a === b) { digraphs.push([a, a === 'X' ? 'Q' : 'X']); i += 1; }
      else { digraphs.push([a, b]); i += 2; }
    }
    return digraphs;
  }

  register({
    id: 'playfair',
    label: 'Playfair',
    fields: [{ name: 'keyword', label: 'Keyword', type: 'text', placeholder: 'e.g. MONARCHY' }],
    randomKey() {
      const keyword = pickDictionaryWord(5, 9);
      return { key: { keyword }, values: { keyword } };
    },
    keyFromValues(values) {
      const k = onlyLetters(values.keyword);
      validateLength(k, 'Keyword');
      return { keyword: k };
    },
    keyInfo(key) { return `keyword=${key.keyword}`; },
    encrypt(pt, key) {
      const { grid, pos } = buildPlayfairGrid(key.keyword);
      const digraphs = playfairDigraphs(pt);
      let out = '';
      for (const [a, b] of digraphs) {
        const [ra, ca] = pos[a], [rb, cb] = pos[b];
        if (ra === rb) out += grid[ra][(ca + 1) % 5] + grid[rb][(cb + 1) % 5];
        else if (ca === cb) out += grid[(ra + 1) % 5][ca] + grid[(rb + 1) % 5][cb];
        else out += grid[ra][cb] + grid[rb][ca];
      }
      return out;
    },
    decrypt(ct, key) {
      const { grid, pos } = buildPlayfairGrid(key.keyword);
      let out = '';
      for (let i = 0; i < ct.length; i += 2) {
        const a = ct[i], b = ct[i + 1];
        const [ra, ca] = pos[a], [rb, cb] = pos[b];
        if (ra === rb) out += grid[ra][(ca + 4) % 5] + grid[rb][(cb + 4) % 5];
        else if (ca === cb) out += grid[(ra + 4) % 5][ca] + grid[(rb + 4) % 5][cb];
        else out += grid[ra][cb] + grid[rb][ca];
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Hill cipher (2x2 or 3x3, matrix mod 26)
  // ---------------------------------------------------------------------
  function egcd(a, b) { if (b === 0) return [a, 1, 0]; const [g, x, y] = egcd(b, a % b); return [g, y, x - Math.floor(a / b) * y]; }
  function modInverse(a, m) { const [g, x] = egcd(mod(a, m), m); if (g !== 1) return null; return mod(x, m); }

  function matDet(mat, n) {
    if (n === 2) return mod(mat[0][0] * mat[1][1] - mat[0][1] * mat[1][0], 26);
    // 3x3
    return mod(
      mat[0][0] * (mat[1][1] * mat[2][2] - mat[1][2] * mat[2][1])
      - mat[0][1] * (mat[1][0] * mat[2][2] - mat[1][2] * mat[2][0])
      + mat[0][2] * (mat[1][0] * mat[2][1] - mat[1][1] * mat[2][0]), 26);
  }

  function matInverse(mat, n) {
    const det = matDet(mat, n);
    const detInv = modInverse(det, 26);
    if (detInv === null) return null;
    let adj;
    if (n === 2) {
      adj = [[mat[1][1], -mat[0][1]], [-mat[1][0], mat[0][0]]];
    } else {
      const cof = (r, c) => {
        const rows = [0, 1, 2].filter((i) => i !== r);
        const cols = [0, 1, 2].filter((i) => i !== c);
        const m2 = [[mat[rows[0]][cols[0]], mat[rows[0]][cols[1]]], [mat[rows[1]][cols[0]], mat[rows[1]][cols[1]]]];
        const sign = (r + c) % 2 === 0 ? 1 : -1;
        return sign * (m2[0][0] * m2[1][1] - m2[0][1] * m2[1][0]);
      };
      const cofactor = [[0, 0, 0], [0, 0, 0], [0, 0, 0]];
      for (let r = 0; r < 3; r++) for (let c = 0; c < 3; c++) cofactor[r][c] = cof(r, c);
      // adjugate = transpose of cofactor matrix
      adj = [[cofactor[0][0], cofactor[1][0], cofactor[2][0]], [cofactor[0][1], cofactor[1][1], cofactor[2][1]], [cofactor[0][2], cofactor[1][2], cofactor[2][2]]];
    }
    return adj.map((row) => row.map((v) => mod(v * detInv, 26)));
  }

  function matVecMul(mat, vec, n) {
    const out = new Array(n).fill(0);
    for (let r = 0; r < n; r++) { let s = 0; for (let c = 0; c < n; c++) s += mat[r][c] * vec[c]; out[r] = mod(s, 26); }
    return out;
  }

  function randomInvertibleMatrix(n) {
    for (let tries = 0; tries < 500; tries++) {
      const mat = Array.from({ length: n }, () => Array.from({ length: n }, () => randInt(0, 25)));
      if (matInverse(mat, n)) return mat;
    }
    return n === 2 ? [[3, 3], [2, 5]] : [[6, 24, 1], [13, 16, 10], [20, 17, 15]];
  }

  register({
    id: 'hill',
    label: 'Hill',
    fields: [
      { name: 'size', label: 'Matrix size (2 or 3)', type: 'number', min: 2, max: 3 },
      { name: 'matrix', label: 'Matrix rows (comma-separated, one row per line, 0-25)', type: 'textarea', placeholder: '3,3\n2,5' },
    ],
    randomKey() {
      const size = randChoice([2, 2, 3]); // favor 2x2 slightly, both supported
      const matrix = randomInvertibleMatrix(size);
      const matrixText = matrix.map((row) => row.join(',')).join('\n');
      return { key: { size, matrix }, values: { size: String(size), matrix: matrixText } };
    },
    keyFromValues(values) {
      const size = parseInt(values.size, 10);
      if (size !== 2 && size !== 3) throw new Error('Hill matrix size must be 2 or 3.');
      const rows = values.matrix.trim().split('\n').map((line) => line.split(',').map((v) => parseInt(v.trim(), 10)));
      if (rows.length !== size || rows.some((r) => r.length !== size || r.some((v) => !Number.isInteger(v) || v < 0 || v > 25))) {
        throw new Error(`Matrix must be ${size}x${size} with integer entries 0-25.`);
      }
      if (!matInverse(rows, size)) throw new Error('Matrix is not invertible mod 26 (choose different values).');
      return { size, matrix: rows };
    },
    keyInfo(key) { return `${key.size}x${key.size} matrix=[${key.matrix.map((r) => r.join(' ')).join(' / ')}]`; },
    encrypt(pt, key) {
      const n = key.size;
      let padded = pt;
      while (padded.length % n !== 0) padded += 'X';
      let out = '';
      for (let i = 0; i < padded.length; i += n) {
        const vec = padded.slice(i, i + n).split('').map(letterNum);
        const c = matVecMul(key.matrix, vec, n);
        out += c.map(numLetter).join('');
      }
      return out;
    },
    decrypt(ct, key) {
      const n = key.size;
      const inv = matInverse(key.matrix, n);
      let out = '';
      for (let i = 0; i < ct.length; i += n) {
        const vec = ct.slice(i, i + n).split('').map(letterNum);
        const p = matVecMul(inv, vec, n);
        out += p.map(numLetter).join('');
      }
      return out;
    },
  });

  // ---------------------------------------------------------------------
  // Enigma (Wehrmacht Enigma I: rotors I-V, reflector B/C, ring settings,
  // initial positions, plugboard). Standard historical wiring tables.
  // ---------------------------------------------------------------------
  const ROTOR_WIRING = {
    I: 'EKMFLGDQVZNTOWYHXUSPAIBRCJ',
    II: 'AJDKSIRUXBLHWTMCQGZNPYFVOE',
    III: 'BDFHJLCPRTXVZNYEIWGAKMUSQO',
    IV: 'ESOVPZJAYQUIRHXLNFTGKDCMWB',
    V: 'VZBRGITYUPSDNHLXAWMJQOFECK',
  };
  const ROTOR_NOTCH = { I: 'Q', II: 'E', III: 'V', IV: 'J', V: 'Z' };
  const REFLECTOR_WIRING = {
    B: 'YRUHQSLDPXNGOKMIEBFZCWVJAT',
    C: 'FVPJIAOYEDRZXWGCTKUQSBNMHL',
  };

  function buildEnigmaMachine(key) {
    // key.rotors / key.ringSettings / key.initialPositions are stored LEFT TO
    // RIGHT (matching the field labels, and the standard human/historical
    // convention - e.g. Colossus's enigma_solver.c report, whose rotor[0] is
    // documented as "the LEFTMOST wheel"). stepRotors()/encodeChar() below
    // index [0]=right (fastest-stepping) .. [2]=left, so reverse once here at
    // the boundary rather than reinterpreting every internal index.
    const rotorNames = key.rotors.slice().reverse();
    const rotors = rotorNames.map((name) => {
      const wiring = ROTOR_WIRING[name].split('').map(letterNum);
      const inverse = new Array(26);
      wiring.forEach((w, i) => { inverse[w] = i; });
      return { wiring, inverse, notch: letterNum(ROTOR_NOTCH[name]) };
    });
    const reflector = REFLECTOR_WIRING[key.reflector].split('').map(letterNum);
    const positions = key.initialPositions.slice().reverse().map(letterNum);
    const rings = key.ringSettings.slice().reverse().map((r) => r - 1);
    const plugMap = new Array(26);
    for (let i = 0; i < 26; i++) plugMap[i] = i;
    (key.plugboard || []).forEach(([a, b]) => { const an = letterNum(a), bn = letterNum(b); plugMap[an] = bn; plugMap[bn] = an; });

    function stepRotors() {
      const middleAtNotch = positions[1] === rotors[1].notch;
      const rightAtNotch = positions[0] === rotors[0].notch;
      let stepMiddle = false, stepLeft = false;
      if (middleAtNotch) { stepMiddle = true; stepLeft = true; }
      if (rightAtNotch) { stepMiddle = true; }
      if (stepLeft) positions[2] = mod(positions[2] + 1, 26);
      if (stepMiddle) positions[1] = mod(positions[1] + 1, 26);
      positions[0] = mod(positions[0] + 1, 26);
    }

    function encodeChar(ch) {
      stepRotors();
      let c = letterNum(ch);
      c = plugMap[c];
      // right (0) -> middle (1) -> left (2)
      for (let i = 0; i < 3; i++) {
        const offset = positions[i] - rings[i];
        const entry = mod(c + offset, 26);
        const wired = rotors[i].wiring[entry];
        c = mod(wired - offset, 26);
      }
      c = reflector[c];
      // left (2) -> middle (1) -> right (0), using inverse wiring
      for (let i = 2; i >= 0; i--) {
        const offset = positions[i] - rings[i];
        const entry = mod(c + offset, 26);
        const wired = rotors[i].inverse[entry];
        c = mod(wired - offset, 26);
      }
      c = plugMap[c];
      return numLetter(c);
    }

    // Report positions left-to-right too (reverse back), matching key.initialPositions.
    return { encodeChar, getPositions: () => positions.slice().reverse() };
  }

  function enigmaProcess(text, key) {
    const machine = buildEnigmaMachine(key);
    return text.split('').map((ch) => machine.encodeChar(ch)).join('');
  }

  function randomPlugboard() {
    const letters = shuffled(ALPHABET.split(''));
    const pairCount = randChoice([0, 2, 4, 6, 8, 10]) / 2;
    const pairs = [];
    for (let i = 0; i < pairCount; i++) pairs.push([letters[2 * i], letters[2 * i + 1]]);
    return pairs;
  }

  register({
    id: 'enigma',
    label: 'Enigma',
    fields: [
      { name: 'rotors', label: 'Rotors, left to right (e.g. II-V-I)', type: 'text', placeholder: 'II-V-I' },
      { name: 'ringSettings', label: 'Ring settings, left to right (1-26, e.g. 4-11-22)', type: 'text', placeholder: '4-11-22' },
      { name: 'initialPositions', label: 'Initial rotor positions, left to right (e.g. QCM)', type: 'text', placeholder: 'QCM' },
      { name: 'reflector', label: 'Reflector (B or C)', type: 'text', placeholder: 'B' },
      { name: 'plugboard', label: 'Plugboard pairs (e.g. AB CD EF), or blank', type: 'text', placeholder: 'AB CD EF' },
    ],
    randomKey() {
      const rotors = shuffled(['I', 'II', 'III', 'IV', 'V']).slice(0, 3);
      const ringSettings = [randInt(1, 26), randInt(1, 26), randInt(1, 26)];
      const initialPositions = [randChoice(ALPHABET.split('')), randChoice(ALPHABET.split('')), randChoice(ALPHABET.split(''))];
      const reflector = randChoice(['B', 'C']);
      const plugboard = randomPlugboard();
      const key = { rotors, ringSettings, initialPositions, reflector, plugboard };
      const values = {
        rotors: rotors.join('-'),
        ringSettings: ringSettings.join('-'),
        initialPositions: initialPositions.join(''),
        reflector,
        plugboard: plugboard.map((p) => p.join('')).join(' '),
      };
      return { key, values };
    },
    keyFromValues(values) {
      const rotors = values.rotors.toUpperCase().split(/[-,\s]+/).filter(Boolean);
      if (rotors.length !== 3 || rotors.some((r) => !ROTOR_WIRING[r])) throw new Error('Specify 3 rotors from I, II, III, IV, V (e.g. II-V-I).');
      const ringSettings = values.ringSettings.split(/[-,\s]+/).filter(Boolean).map((v) => parseInt(v, 10));
      if (ringSettings.length !== 3 || ringSettings.some((v) => !Number.isInteger(v) || v < 1 || v > 26)) throw new Error('Specify 3 ring settings 1-26 (e.g. 4-11-22).');
      const initialPositions = onlyLetters(values.initialPositions).split('');
      if (initialPositions.length !== 3) throw new Error('Specify 3 initial rotor positions (e.g. QCM).');
      const reflector = values.reflector.trim().toUpperCase();
      if (!REFLECTOR_WIRING[reflector]) throw new Error('Reflector must be B or C.');
      const plugboard = onlyLetters(values.plugboard).match(/.{1,2}/g) || [];
      const plugPairs = plugboard.filter((p) => p.length === 2).map((p) => [p[0], p[1]]);
      return { rotors, ringSettings, initialPositions, reflector, plugboard: plugPairs };
    },
    keyInfo(key) {
      return `rotors=${key.rotors.join('-')} rings=${key.ringSettings.join('-')} start=${key.initialPositions.join('')} reflector=${key.reflector}` +
        (key.plugboard && key.plugboard.length ? ` plugboard=${key.plugboard.map((p) => p.join('')).join(' ')}` : ' plugboard=none');
    },
    encrypt(pt, key) { return enigmaProcess(pt, key); },
    decrypt(ct, key) { return enigmaProcess(ct, key); }, // self-reciprocal given identical settings
  });

  // ---------------------------------------------------------------------
  // Typex (British WW2 rotor machine, based on Enigma with several
  // improvements). Five rotors instead of three - the two nearest the
  // keyboard/plugboard never step ("static"), only the three nearest the
  // reflector do - and each rotor can carry several stepping points (real
  // Typex rotor casings reportedly held 5, 7, or 9 notches, vs. Enigma's
  // one), plus each rotor can be inserted "reversed" (physically flipped),
  // doubling the usable wirings per physical rotor. Typex also replaces
  // Enigma's plugboard with a full 26-letter substitution "input plugboard"
  // (not restricted to swapped pairs) ahead of the rotors, and - in the
  // Mark 22 modelled here - makes the reflector itself a configurable set
  // of plugboard pairs rather than a fixed wiring table.
  //
  // No genuine Typex rotor wiring has ever been declassified, so - like
  // GCHQ's own CyberChef Typex simulator, which this implementation is
  // checked against - this cipher exposes the rotor wirings, reflector,
  // and plugboard as free-text key material rather than a fixed named set
  // (there's no historical "rotor I/II/III" to name here the way there is
  // for Enigma). Algorithm verified letter-for-letter against CyberChef's
  // own "Typex: basic" test vector (see scripts/test_ciphers.js) - the
  // simplest of CyberChef's official Typex tests, run with no keyboard
  // emulation, which is the same convention every other cipher in this
  // tool uses (plain A-Z in, A-Z out); CyberChef's other two Typex tests
  // additionally emulate the physical keyboard's letter-combination
  // shift-in/out encoding of digits, punctuation and spaces, which is a
  // keyboard-driven text convention rather than part of the core cipher,
  // so it's intentionally not reproduced here.
  // ---------------------------------------------------------------------

  // Physically "flip" a rotor: reversing it negates both which input
  // contact each wire starts from and which output contact it ends at,
  // each mod 26 (this is how CyberChef's Typex simulator - and, per its
  // author, the real machine's reversible wiring cores - models it).
  function typexReverseWiring(wiring) {
    const out = new Array(26);
    for (let i = 0; i < 26; i++) {
      const input = mod(26 - letterNum(wiring[i]), 26);
      out[input] = numLetter(mod(26 - i, 26));
    }
    return out.join('');
  }

  function buildTypexRotor(wiring, steps, reversed, ringSetting, initialPosition) {
    const w = reversed ? typexReverseWiring(wiring) : wiring;
    const map = new Array(26), inverse = new Array(26);
    for (let i = 0; i < 26; i++) { const b = letterNum(w[i]); map[i] = b; inverse[b] = i; }
    const rs = ringSetting - 1;
    const stepSet = new Set();
    for (const ch of steps) stepSet.add(mod(letterNum(ch) - rs, 26));
    return { map, inverse, steps: stepSet, pos: mod(letterNum(initialPosition) - rs, 26) };
  }

  // Typex's input plugboard is a full substitution rather than swapped
  // pairs, and (per CyberChef, whose approach is followed here to stay
  // cross-checkable) its wiring is read "backwards" relative to a rotor's -
  // letter i's plugboard partner is the letter *negated* mod 26, i.e.
  // 26-i's wiring entry - modelling Typex's current flowing through the
  // input stage in the opposite rotational sense from Enigma's plugboard.
  function typexPlugboardMaps(wiring) {
    const map = new Array(26), inverse = new Array(26);
    for (let i = 0; i < 26; i++) {
      const b = mod(26 - letterNum(wiring[i]), 26);
      map[i] = b;
      inverse[b] = i;
    }
    return { map, inverse };
  }

  function buildTypexMachine(key) {
    // key.rotors/ringSettings/initialPositions are LEFT TO RIGHT (matching
    // the field labels); reverse once here so index 0-1 are the two static
    // rotors nearest the plugboard and index 2 (fastest) .. 4 (slowest) are
    // the ones that step - mirroring buildEnigmaMachine's own convention.
    const builtLeftToRight = key.rotors.map((spec, i) =>
      buildTypexRotor(spec.wiring, spec.steps, spec.reversed, key.ringSettings[i], key.initialPositions[i])
    );
    const rotors = builtLeftToRight.slice().reverse();
    const reflector = new Array(26);
    key.reflectorPairs.forEach(([a, b]) => { const an = letterNum(a), bn = letterNum(b); reflector[an] = bn; reflector[bn] = an; });
    const { map: plugMap, inverse: plugInverse } = typexPlugboardMaps(key.plugboardWiring);

    function stepRotors() {
      const fast = rotors[2], mid = rotors[3];
      fast.pos = mod(fast.pos + 1, 26);
      // Same double-stepping anomaly as Enigma, just among the three
      // rotors that step at all (indices 2-4) instead of all three rotors.
      if (fast.steps.has(fast.pos) || mid.steps.has(mod(mid.pos + 1, 26))) {
        mid.pos = mod(mid.pos + 1, 26);
        if (mid.steps.has(mid.pos)) {
          const slow = rotors[4];
          slow.pos = mod(slow.pos + 1, 26);
        }
      }
    }

    function encodeChar(ch) {
      stepRotors();
      let c = letterNum(ch);
      c = plugMap[c];
      for (const r of rotors) c = mod(r.map[mod(c + r.pos, 26)] - r.pos, 26);
      c = reflector[c];
      for (let i = rotors.length - 1; i >= 0; i--) { const r = rotors[i]; c = mod(r.inverse[mod(c + r.pos, 26)] - r.pos, 26); }
      c = plugInverse[c];
      return numLetter(c);
    }

    // Report positions left-to-right too (reverse back), matching key.initialPositions.
    return { encodeChar, getPositions: () => rotors.map((r) => r.pos).reverse() };
  }

  function typexProcess(text, key) {
    const machine = buildTypexMachine(key);
    return text.split('').map((ch) => machine.encodeChar(ch)).join('');
  }

  function parseTypexReflectorPairs(raw) {
    const letters = onlyLetters(raw);
    if (letters.length !== 26) throw new Error('Reflector wiring must be 13 space-separated letter pairs covering all 26 letters (e.g. AN BC FG IE KD LU MH OR TS VZ WQ XJ YP).');
    const pairs = letters.match(/.{2}/g);
    const seen = new Set();
    for (const pair of pairs) {
      const [a, b] = pair;
      if (a === b || seen.has(a) || seen.has(b)) throw new Error(`Reflector wiring must connect each letter exactly once (problem near "${pair}").`);
      seen.add(a); seen.add(b);
    }
    return pairs.map((p) => [p[0], p[1]]);
  }

  function randomTypexRotorSpec() {
    const wiring = shuffled(ALPHABET.split('')).join('');
    // Real Typex rotor casings reportedly held 5, 7, or 9 notches (vs.
    // Enigma's single notch per rotor).
    const stepCount = randChoice([5, 7, 9]);
    const steps = shuffled(ALPHABET.split('')).slice(0, stepCount).join('');
    return { wiring, steps };
  }
  function randomTypexReflectorPairs() {
    const letters = shuffled(ALPHABET.split(''));
    const pairs = [];
    for (let i = 0; i < 26; i += 2) pairs.push([letters[i], letters[i + 1]]);
    return pairs;
  }

  register({
    id: 'typex',
    label: 'Typex',
    fields: [
      {
        name: 'rotors',
        label: '5 rotors, left to right, one per line: 26-letter wiring optionally followed by <STEPPINGPOINTS (rotors 4 and 5 - the last two - are the static ones)',
        type: 'textarea',
        rows: 5,
        placeholder: 'MCYLPQUVRXGSAOWNBJEZDTFKHI<BFHNQUW\nKHWENRCBISXJQGOFMAPVYZDLTU<BFHNQUW\nBYPDZMGIKQCUSATREHOJNLFWXV<BFHNQUW\nZANJCGDLVHIXOBRPMSWQUKFYET<BFHNQUW\nQXBGUTOVFCZPJIHSWERYNDAMLK<BFHNQUW',
      },
      { name: 'reversed', label: 'Rotors reversed, left to right (5 letters, Y/N, e.g. NNNYY)', type: 'text', placeholder: 'NNNYY' },
      { name: 'ringSettings', label: 'Ring settings, left to right (1-26, e.g. 2-4-6-8-10)', type: 'text', placeholder: '2-4-6-8-10' },
      { name: 'initialPositions', label: 'Initial rotor positions, left to right (e.g. CEGIK)', type: 'text', placeholder: 'CEGIK' },
      { name: 'reflector', label: 'Reflector: 13 space-separated letter pairs covering A-Z', type: 'text', placeholder: 'AN BC FG IE KD LU MH OR TS VZ WQ XJ YP' },
      { name: 'plugboard', label: 'Input plugboard: 26-letter substitution (A -> 1st letter, B -> 2nd, ...), or blank for none', type: 'text', placeholder: 'EHZTLCVKFRPQSYANBUIWOJXGMD' },
    ],
    randomKey() {
      const rotors = Array.from({ length: 5 }, () => randomTypexRotorSpec());
      const reversedFlags = Array.from({ length: 5 }, () => randChoice([true, false]));
      rotors.forEach((r, i) => { r.reversed = reversedFlags[i]; });
      const ringSettings = Array.from({ length: 5 }, () => randInt(1, 26));
      const initialPositions = Array.from({ length: 5 }, () => randChoice(ALPHABET.split('')));
      const reflectorPairs = randomTypexReflectorPairs();
      const plugboardWiring = shuffled(ALPHABET.split('')).join('');
      const key = { rotors, ringSettings, initialPositions, reflectorPairs, plugboardWiring };
      const values = {
        rotors: rotors.map((r) => `${r.wiring}<${r.steps}`).join('\n'),
        reversed: reversedFlags.map((b) => (b ? 'Y' : 'N')).join(''),
        ringSettings: ringSettings.join('-'),
        initialPositions: initialPositions.join(''),
        reflector: reflectorPairs.map((p) => p.join('')).join(' '),
        plugboard: plugboardWiring,
      };
      return { key, values };
    },
    keyFromValues(values) {
      const specLines = (values.rotors || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
      if (specLines.length !== 5) throw new Error('Specify 5 rotors, one per line (each: 26-letter wiring, optionally <STEPPINGPOINTS).');
      const rotors = specLines.map((spec, i) => {
        const [wiringRaw, stepsRaw] = spec.split('<');
        const wiring = onlyLetters(wiringRaw);
        if (wiring.length !== 26 || new Set(wiring).size !== 26) throw new Error(`Rotor ${i + 1} wiring must contain exactly the 26 letters A-Z, each once.`);
        const steps = onlyLetters(stepsRaw || '');
        if (new Set(steps).size !== steps.length) throw new Error(`Rotor ${i + 1} stepping points must not repeat a letter.`);
        return { wiring, steps };
      });
      const reversedStr = (values.reversed || '').trim().toUpperCase();
      if (!/^[YN01]{5}$/.test(reversedStr)) throw new Error('Specify reversed flags for all 5 rotors as Y/N (e.g. NNNYY).');
      reversedStr.split('').forEach((ch, i) => { rotors[i].reversed = (ch === 'Y' || ch === '1'); });
      const ringSettings = values.ringSettings.split(/[-,\s]+/).filter(Boolean).map((v) => parseInt(v, 10));
      if (ringSettings.length !== 5 || ringSettings.some((v) => !Number.isInteger(v) || v < 1 || v > 26)) throw new Error('Specify 5 ring settings 1-26 (e.g. 2-4-6-8-10).');
      const initialPositions = onlyLetters(values.initialPositions).split('');
      if (initialPositions.length !== 5) throw new Error('Specify 5 initial rotor positions (e.g. CEGIK).');
      const reflectorPairs = parseTypexReflectorPairs(values.reflector);
      const plugRaw = onlyLetters(values.plugboard);
      const plugboardWiring = plugRaw ? plugRaw : ALPHABET;
      if (plugboardWiring.length !== 26 || new Set(plugboardWiring).size !== 26) throw new Error('Input plugboard must be blank, or exactly the 26 letters A-Z each once.');
      return { rotors, ringSettings, initialPositions, reflectorPairs, plugboardWiring };
    },
    keyInfo(key) {
      const rotorsStr = key.rotors.map((r) => `${r.wiring}<${r.steps}${r.reversed ? '(rev)' : ''}`).join('|');
      return `rotors=${rotorsStr} rings=${key.ringSettings.join('-')} start=${key.initialPositions.join('')}` +
        ` reflector=${key.reflectorPairs.map((p) => p.join('')).join(' ')} plugboard=${key.plugboardWiring}`;
    },
    encrypt(pt, key) { return typexProcess(pt, key); },
    decrypt(ct, key) { return typexProcess(ct, key); }, // self-reciprocal given identical settings
  });

  // ---------------------------------------------------------------------
  // Solitaire / Pontifex (Bruce Schneier). A 54-card deck (52 cards + 2
  // distinguishable jokers) generates a keystream: move joker A down 1 card,
  // move joker B down 2, triple-cut around the jokers, count-cut by the
  // bottom card's value, then read off an output card by counting from the
  // top card's value - skip and repeat from the top if a joker comes up.
  // Cards are numbered 1-52 in bridge suit order (clubs, diamonds, hearts,
  // spades) plus two extra ids for the jokers; keystream/cut values fold
  // both jokers to 53, and the final 1-26 keystream value folds every card
  // above 26 down by 26 (so both black and red court cards of the same rank
  // give the same value). Algorithm verified letter-for-letter against all
  // three official worked examples on schneier.com/academic/solitaire (see
  // scripts/test_ciphers.js).
  // ---------------------------------------------------------------------
  const SOLITAIRE_JOKER_A = 53;
  const SOLITAIRE_JOKER_B = 54;
  function solitaireUnkeyedDeck() {
    const d = [];
    for (let i = 1; i <= 52; i++) d.push(i);
    d.push(SOLITAIRE_JOKER_A, SOLITAIRE_JOKER_B);
    return d;
  }
  function solitaireIsJoker(c) { return c === SOLITAIRE_JOKER_A || c === SOLITAIRE_JOKER_B; }
  function solitaireCardValue(c) { return solitaireIsJoker(c) ? 53 : c; } // 1-53, for cut amounts
  function solitaireKeystreamValue(c) { return c <= 26 ? c : c - 26; } // 1-26, for the actual keystream
  // Card id -> display name, e.g. 14 -> "A-diamonds", 53/54 -> "Joker A"/"Joker B".
  const SOLITAIRE_SUITS = ['clubs', 'diamonds', 'hearts', 'spades'];
  const SOLITAIRE_RANKS = ['A', '2', '3', '4', '5', '6', '7', '8', '9', '10', 'J', 'Q', 'K'];
  function solitaireCardName(c) {
    if (c === SOLITAIRE_JOKER_A) return 'Joker A';
    if (c === SOLITAIRE_JOKER_B) return 'Joker B';
    const suit = SOLITAIRE_SUITS[Math.floor((c - 1) / 13)];
    const rank = SOLITAIRE_RANKS[(c - 1) % 13];
    return `${rank}-${suit}`;
  }
  function solitaireMoveJoker(deck, jokerVal, steps) {
    const n = deck.length;
    for (let s = 0; s < steps; s++) {
      const idx = deck.indexOf(jokerVal);
      let newIdx = idx + 1;
      if (newIdx >= n) newIdx = 1; // wrap past the bottom -> just below the top card
      deck.splice(idx, 1);
      deck.splice(newIdx, 0, jokerVal);
    }
  }
  function solitaireTripleCut(deck) {
    const ia = deck.indexOf(SOLITAIRE_JOKER_A), ib = deck.indexOf(SOLITAIRE_JOKER_B);
    const lo = Math.min(ia, ib), hi = Math.max(ia, ib);
    return deck.slice(hi + 1).concat(deck.slice(lo, hi + 1)).concat(deck.slice(0, lo));
  }
  function solitaireCountCut(deck, n) {
    if (n === undefined) n = solitaireCardValue(deck[deck.length - 1]);
    if (n === 0) return deck.slice();
    return deck.slice(n, deck.length - 1).concat(deck.slice(0, n)).concat([deck[deck.length - 1]]);
  }
  // One full round (mutates `deck` in place to its post-round state). Returns
  // a trace object; `.outputCard` is null when a joker came up (caller should
  // run another round immediately, per "start over again with step 1").
  function solitaireRoundTraced(deck) {
    const before = deck.slice();
    solitaireMoveJoker(deck, SOLITAIRE_JOKER_A, 1);
    const afterA = deck.slice();
    solitaireMoveJoker(deck, SOLITAIRE_JOKER_B, 2);
    const afterB = deck.slice();
    const afterTriple = solitaireTripleCut(deck);
    const bottomCard = afterTriple[afterTriple.length - 1];
    const cutN = solitaireCardValue(bottomCard);
    const afterCount = solitaireCountCut(afterTriple);
    for (let i = 0; i < afterCount.length; i++) deck[i] = afterCount[i];
    const topCard = deck[0];
    const topVal = solitaireCardValue(topCard);
    const outIdx = topVal % deck.length;
    const rawOutput = deck[outIdx];
    const isJoker = solitaireIsJoker(rawOutput);
    return {
      before, afterA, afterB, afterTriple, bottomCard, cutN, afterCount,
      topCard, topVal, outIdx, rawOutput, isJoker,
      outputCard: isJoker ? null : rawOutput,
      keystreamValue: isJoker ? null : solitaireKeystreamValue(rawOutput),
    };
  }
  // Keeps calling solitaireRoundTraced until a non-joker output appears;
  // returns {rounds: [...every attempt...], keystreamValue}.
  function solitaireNextKeystreamValue(deck) {
    const rounds = [];
    for (let guard = 0; guard < 1000; guard++) {
      const r = solitaireRoundTraced(deck);
      rounds.push(r);
      if (!r.isJoker) return { rounds, keystreamValue: r.keystreamValue };
    }
    throw new Error('Solitaire: too many consecutive jokers (deck may be corrupt).');
  }
  function solitaireRawKeystream(deck, n) {
    const out = [];
    while (out.length < n) out.push(solitaireNextKeystreamValue(deck).keystreamValue);
    return out;
  }
  // Passphrase keying (Schneier's "keying method 3"): repeat move-A, move-B,
  // triple-cut, a normal count-cut, then a SECOND count-cut using the
  // passphrase letter's value (A=1..Z=26) instead of the bottom card - once
  // per passphrase character, starting from the unkeyed deck.
  function solitairePassphraseKey(passphrase) {
    const deck = solitaireUnkeyedDeck();
    for (const ch of passphrase) {
      solitaireMoveJoker(deck, SOLITAIRE_JOKER_A, 1);
      solitaireMoveJoker(deck, SOLITAIRE_JOKER_B, 2);
      let d = solitaireTripleCut(deck);
      d = solitaireCountCut(d);
      d = solitaireCountCut(d, letterNum(ch) + 1);
      for (let i = 0; i < d.length; i++) deck[i] = d[i];
    }
    return deck;
  }
  // Solitaire's own 1-26 (not 0-25) letter arithmetic: A+A=B, and wraparound
  // only kicks in once the sum actually exceeds 26 - this is NOT the same as
  // ordinary 0-indexed mod-26 addition (verified against schneier.com's own
  // "DONOTUSEPC" worked example, which pins this exact behavior).
  function solitaireAdd(p, k) { let s = p + k; if (s > 26) s -= 26; return s; }
  function solitaireSub(c, k) { let s = c - k; if (s <= 0) s += 26; return s; }

  register({
    id: 'solitaire',
    label: 'Solitaire (Pontifex)',
    fields: [{ name: 'passphrase', label: 'Passphrase (keys the deck - the longer the better)', type: 'textarea', placeholder: 'e.g. a long, hard-to-guess phrase' }],
    randomKey() {
      const passphrase = pickDictionaryWord(6, 10) + pickDictionaryWord(6, 10);
      return { key: { passphrase }, values: { passphrase } };
    },
    keyFromValues(values) {
      const passphrase = onlyLetters(values.passphrase);
      validateLength(passphrase, 'Passphrase');
      return { passphrase };
    },
    keyInfo(key) { return `passphrase=${key.passphrase}`; },
    encrypt(pt, key) {
      const deck = solitairePassphraseKey(key.passphrase);
      const ks = solitaireRawKeystream(deck, pt.length).map(solitaireKeystreamValue);
      return pt.split('').map((ch, i) => numLetter(solitaireAdd(letterNum(ch) + 1, ks[i]) - 1)).join('');
    },
    decrypt(ct, key) {
      const deck = solitairePassphraseKey(key.passphrase);
      const ks = solitaireRawKeystream(deck, ct.length).map(solitaireKeystreamValue);
      return ct.split('').map((ch, i) => numLetter(solitaireSub(letterNum(ch) + 1, ks[i]) - 1)).join('');
    },
  });

  // ---------------------------------------------------------------------
  // Mirdek (Paul Crowley). Two 26-card piles ("left" and "right", each a
  // permutation of A-Z - one letter per card, colour/suit only ever matters
  // as a way to split the 52-card deck into these two halves) plus a
  // transient "discard" pile. Two primitive moves - a counted cut (draw the
  // right pile's top card, cut the left pile by its value) and a letter
  // search (deal the left pile onto two alternating piles until a target
  // letter appears, then reassemble) - drive initialisation, keying, mixing,
  // and encryption. Algorithm verified step-for-step (every intermediate
  // pile state) against the full worked example at
  // ciphergoth.org/crypto/mirdek/example.html (see scripts/test_ciphers.js).
  // Piles are stored top-card-first regardless of face-up/face-down-ness.
  // ---------------------------------------------------------------------
  function mirdekVal(ch) { return letterNum(ch) + 1; } // A=1..Z=26

  // One non-cascading counted-cut step: draw right's top card (its LAST
  // array element - see file header), cut left by that card's value.
  function mirdekCountedCutStep(state) {
    const { left, right, discard } = state;
    const card = right[right.length - 1];
    const newRight = right.slice(0, -1);
    const newDiscard = [card].concat(discard);
    const n = mirdekVal(card);
    const moved = left.slice(0, n);
    const newLeft = left.slice(n).concat(moved);
    return { left: newLeft, right: newRight, discard: newDiscard, drawnCard: card, n, emptied: newRight.length === 0 };
  }
  // Full counted cut, cascading (swap piles and cut again) if the right
  // pile empties out - used by the encrypt/decrypt hot path.
  function mirdekCountedCut(state) {
    const r = mirdekCountedCutStep(state);
    if (r.emptied) return mirdekCountedCut({ left: r.discard, right: r.left, discard: [] });
    return { left: r.left, right: r.right, discard: r.discard };
  }
  // Same operation, but returns every sub-cut (including cascades) for the
  // visualizer instead of just the final state.
  function mirdekCountedCutWithTrace(state) {
    const steps = [];
    let cur = state;
    for (let guard = 0; guard < 1000; guard++) {
      const r = mirdekCountedCutStep(cur);
      const after = { left: r.left, right: r.right, discard: r.discard };
      steps.push({ before: cur, drawnCard: r.drawnCard, n: r.n, after, emptied: r.emptied });
      if (!r.emptied) return { state: after, steps };
      cur = { left: r.discard, right: r.left, discard: [] };
    }
    throw new Error('Mirdek: counted cut cascaded too many times (state may be corrupt).');
  }
  // Deal `left` onto two face-up alternating piles (new cards on top of each)
  // until stopPred(card, dealtCountSoFar) is true; move the pile holding the
  // last-dealt card on top of the other, and put that combined pile beneath
  // the undealt remainder. Drives both the letter search (stop on a target
  // letter) and decryption's "deal N cards" step (stop after N cards).
  function mirdekDealAlternating(leftArr, stopPred) {
    let pileA = [], pileB = [];
    let i = 0, placedInA = true, lastWasA = true, lastCard = null;
    for (; i < leftArr.length;) {
      const card = leftArr[i]; i++;
      if (placedInA) pileA = [card].concat(pileA); else pileB = [card].concat(pileB);
      lastWasA = placedInA; lastCard = card; placedInA = !placedInA;
      if (stopPred(card, i)) break;
    }
    const remaining = leftArr.slice(i);
    const targetPile = lastWasA ? pileA : pileB;
    const otherPile = lastWasA ? pileB : pileA;
    return {
      newLeft: remaining.concat(targetPile, otherPile), lastCard, dealtCount: i,
      pileA, pileB, targetIsA: lastWasA, remaining, dealtSequence: leftArr.slice(0, i),
    };
  }
  function mirdekLetterSearch(leftArr, target) { return mirdekDealAlternating(leftArr, (c) => c === target); }
  function mirdekDealN(leftArr, n) { return mirdekDealAlternating(leftArr, (c, dealt) => dealt === n); }

  function mirdekInit(iv25) {
    const present = new Set(iv25.split(''));
    let missing = 'A';
    for (const ch of ALPHABET) if (!present.has(ch)) { missing = ch; break; }
    return { left: ALPHABET.split(''), right: iv25.split('').concat([missing]), discard: [] };
  }
  function mirdekKeyPhase(state, passphrase) {
    for (const ch of passphrase) {
      state = mirdekCountedCut(state);
      const { newLeft } = mirdekLetterSearch(state.left, ch);
      state = { left: newLeft, right: state.right, discard: state.discard };
    }
    return state;
  }
  function mirdekMixPhase(state) {
    let right = state.left.slice(); // the fully-keyed left pile, put down face-down as the new right
    let left = state.discard.concat(state.right); // discard (unchanged on top) + remaining right, below
    let discard = [];
    while (right.length > 0) {
      const card = right[right.length - 1];
      right = right.slice(0, -1);
      discard = [card].concat(discard);
      const { newLeft } = mirdekLetterSearch(left, card);
      left = newLeft;
    }
    // Final swap: the fully-mixed pile (`left`) becomes the new face-down
    // right pile; the accumulated draws (`discard`) become the new left pile.
    return { left: discard, right: left, discard: [] };
  }
  function mirdekEncryptLetter(state, ptChar) {
    state = mirdekCountedCut(state);
    const { newLeft, dealtCount } = mirdekLetterSearch(state.left, ptChar);
    const ctChar = ALPHABET[dealtCount - 1];
    return { state: { left: newLeft, right: state.right, discard: state.discard }, ctChar };
  }
  function mirdekDecryptLetter(state, ctChar) {
    state = mirdekCountedCut(state);
    const n = mirdekVal(ctChar);
    const { newLeft, lastCard } = mirdekDealN(state.left, n);
    return { state: { left: newLeft, right: state.right, discard: state.discard }, ptChar: lastCard };
  }
  function mirdekSetup(iv25, passphrase) {
    let state = mirdekInit(iv25);
    state = mirdekKeyPhase(state, passphrase);
    state = mirdekMixPhase(state);
    return state;
  }

  register({
    id: 'mirdek',
    label: 'Mirdek',
    fields: [
      { name: 'iv', label: 'Initialization vector (25 distinct letters; encryption only - decryption reads it from the ciphertext)', type: 'text', placeholder: 'e.g. IPDZOWKGSTVARMEQYBCFJNHUL' },
      { name: 'passphrase', label: 'Passphrase (keys the deck)', type: 'text', placeholder: 'e.g. a shared secret phrase' },
    ],
    randomKey() {
      const iv = shuffled(ALPHABET.split('')).slice(0, 25).join('');
      const passphrase = pickDictionaryWord(6, 10) + pickDictionaryWord(6, 10);
      return { key: { iv, passphrase }, values: { iv, passphrase } };
    },
    keyFromValues(values) {
      const passphrase = onlyLetters(values.passphrase);
      validateLength(passphrase, 'Passphrase');
      const iv = onlyLetters(values.iv);
      if (iv && (iv.length !== 25 || new Set(iv).size !== 25)) {
        throw new Error('Initialization vector must be exactly 25 distinct letters (or leave it blank if you are only decrypting).');
      }
      return { iv, passphrase };
    },
    keyInfo(key) { return `passphrase=${key.passphrase}${key.iv ? ` iv=${key.iv}` : ''}`; },
    encrypt(pt, key) {
      if (!key.iv || key.iv.length !== 25 || new Set(key.iv).size !== 25) {
        throw new Error('Encrypting needs a 25-distinct-letter initialization vector.');
      }
      const state = mirdekSetup(key.iv, key.passphrase);
      let st = state, ct = '';
      for (const ch of pt) { const r = mirdekEncryptLetter(st, ch); st = r.state; ct += r.ctChar; }
      return key.iv + ct;
    },
    decrypt(ct, key) {
      if (ct.length < 26) throw new Error('Mirdek ciphertext must start with a 25-letter initialization vector, followed by at least one encrypted letter.');
      const iv = ct.slice(0, 25);
      if (new Set(iv).size !== 25) throw new Error('The first 25 letters of the ciphertext (the initialization vector) must be 25 distinct letters.');
      const message = ct.slice(25);
      const state = mirdekSetup(iv, key.passphrase);
      let st = state, pt = '';
      for (const ch of message) { const r = mirdekDecryptLetter(st, ch); st = r.state; pt += r.ptChar; }
      return pt;
    },
  });

  // ===========================================================================
  // Control / Other: an intentionally diverse "none of the above" bucket for
  // model-10's classifier (see kryptos-classifier/model-10/plans/
  // other_class_plan.html). These three ciphers aren't meant to represent any
  // one "real" historical scheme - they exist so the classifier's training
  // data includes a broad, internally varied region of statistically
  // unfamiliar ciphertext, instead of only ever choosing among the other 27
  // well-defined families above. Each is built from a keystream/substitution
  // primitive - a numeric recurrence, pure positional arithmetic, a seeded
  // PRNG - that no other cipher in this file uses, specifically so this
  // class doesn't duplicate an existing label's actual statistics. All three
  // are genuine invertible ciphers (decrypt() exactly undoes encrypt() given
  // the same key), unlike literal random noise, which cannot be decrypted at
  // all.
  // ===========================================================================

  // --- Control/Other: Beat Cipher --------------------------------------------
  // Two independent numeric "gears" of coprime lengths p1 (17/19/23) and p2
  // (29/31/37/41/43/47), each a random sequence of digits 0-25. The
  // letter-wise keystream is their sum mod 26, each gear read at its own
  // (different) period - like two meshing gears of different tooth counts.
  // p1 and p2 are always drawn from disjoint prime sets, so their product
  // (>= 17*29 = 493) exceeds this project's longest generated message
  // (408 letters) - the combined pattern never completes even one full cycle
  // within a single row, unlike a repeating-keyword polyalphabetic cipher.
  // The keystream is sourced from arithmetic, not English text, a card
  // shuffle, or a spliced disk, the way every other keyed cipher here is.
  // ---------------------------------------------------------------------
  const BEAT_GEAR1_PRIMES = [17, 19, 23];
  const BEAT_GEAR2_PRIMES = [29, 31, 37, 41, 43, 47];
  function beatKeystream(n, gear1, gear2) {
    return mod(gear1[n % gear1.length] + gear2[n % gear2.length], 26);
  }
  register({
    id: 'control_other_beat',
    label: 'Control/Other: Beat Cipher',
    fields: [
      { name: 'gear1', label: 'Gear 1 (dot-separated digits 0-25)', type: 'text', placeholder: 'e.g. 3.11.4.22.9' },
      { name: 'gear2', label: 'Gear 2 (dot-separated digits 0-25)', type: 'text', placeholder: 'e.g. 1.14.20.7.18.5.9' },
    ],
    randomKey() {
      const p1 = randChoice(BEAT_GEAR1_PRIMES);
      const p2 = randChoice(BEAT_GEAR2_PRIMES);
      const gear1 = Array.from({ length: p1 }, () => randInt(0, 25));
      const gear2 = Array.from({ length: p2 }, () => randInt(0, 25));
      return { key: { gear1, gear2 }, values: { gear1: gear1.join('.'), gear2: gear2.join('.') } };
    },
    keyFromValues(values) {
      const parseGear = (raw, name) => {
        const nums = String(raw || '').split(/[.,\s]+/).filter(Boolean).map((s) => parseInt(s, 10));
        if (nums.length < 2 || nums.some((v) => !Number.isInteger(v) || v < 0 || v > 25)) {
          throw new Error(`${name} must be at least 2 dot-separated integers, each 0-25.`);
        }
        return nums;
      };
      return { gear1: parseGear(values.gear1, 'Gear 1'), gear2: parseGear(values.gear2, 'Gear 2') };
    },
    keyInfo(key) { return `gear1=${key.gear1.join('.')} gear2=${key.gear2.join('.')}`; },
    encrypt(pt, key) {
      let out = '';
      for (let n = 0; n < pt.length; n++) {
        out += numLetter(letterNum(pt[n]) + beatKeystream(n, key.gear1, key.gear2));
      }
      return out;
    },
    decrypt(ct, key) {
      let out = '';
      for (let n = 0; n < ct.length; n++) {
        out += numLetter(letterNum(ct[n]) - beatKeystream(n, key.gear1, key.gear2));
      }
      return out;
    },
  });

  // --- Control/Other: Progressive Step Substitution --------------------------
  // A fixed keyed monoalphabetic substitution (built exactly like Simple
  // Substitution's table), plus a second, *positional* shift layered on top
  // that advances by a fixed step every `block` letters - a staircase, not a
  // repeating keyword and not content-driven. The shift is a pure function
  // of letter position, so - unlike an autokey or running-key mechanism - it
  // never varies with, or leaks information about, the plaintext itself.
  // ---------------------------------------------------------------------
  function progressiveShift(n, block, step, start) {
    return mod(start + step * Math.floor(n / block), 26);
  }
  register({
    id: 'control_other_progressive',
    label: 'Control/Other: Progressive Step Substitution',
    fields: [
      { name: 'keyword', label: 'Keyword (builds the base substitution alphabet)', type: 'text', placeholder: 'e.g. SHADOW' },
      { name: 'block', label: 'Block size (letters per step)', type: 'number', min: 2, max: 30 },
      { name: 'step', label: 'Step (shift added every block; -12 to 12, not 0)', type: 'number', min: -12, max: 12 },
      { name: 'start', label: 'Starting shift (0-25)', type: 'number', min: 0, max: 25 },
    ],
    randomKey() {
      const keyword = pickDictionaryWord(5, 9);
      const block = randInt(3, 15);
      const step = randChoice([-11, -9, -7, -5, -3, -2, -1, 1, 2, 3, 5, 7, 9, 11]);
      const start = randInt(0, 25);
      return { key: { keyword, block, step, start }, values: { keyword, block: String(block), step: String(step), start: String(start) } };
    },
    keyFromValues(values) {
      const keyword = onlyLetters(values.keyword);
      validateLength(keyword, 'Keyword');
      const block = parseInt(values.block, 10);
      const step = parseInt(values.step, 10);
      const start = parseInt(values.start, 10);
      if (!Number.isInteger(block) || block < 2 || block > 30) throw new Error('Block size must be an integer from 2 to 30.');
      if (!Number.isInteger(step) || step === 0 || step < -12 || step > 12) throw new Error('Step must be a nonzero integer from -12 to 12.');
      if (!Number.isInteger(start) || start < 0 || start > 25) throw new Error('Starting shift must be an integer from 0 to 25.');
      return { keyword, block, step, start };
    },
    keyInfo(key) { return `keyword=${key.keyword} block=${key.block} step=${key.step} start=${key.start}`; },
    encrypt(pt, key) {
      const sub = keyedAlphabet26(key.keyword).split('');
      let out = '';
      for (let n = 0; n < pt.length; n++) {
        const shift = progressiveShift(n, key.block, key.step, key.start);
        out += sub[mod(letterNum(pt[n]) + shift, 26)];
      }
      return out;
    },
    decrypt(ct, key) {
      const sub = keyedAlphabet26(key.keyword).split('');
      const inv = new Array(26);
      sub.forEach((ch, i) => { inv[letterNum(ch)] = i; });
      let out = '';
      for (let n = 0; n < ct.length; n++) {
        const shift = progressiveShift(n, key.block, key.step, key.start);
        out += numLetter(inv[letterNum(ct[n])] - shift);
      }
      return out;
    },
  });

  // --- Control/Other: Seeded Noise Cipher -------------------------------------
  // A per-letter keystream drawn from a seeded PRNG (mulberry32, already used
  // elsewhere in this file for homophonic code tables) instead of any
  // structured recurrence - the same seed regenerates the identical
  // keystream for decryption, so this is a genuine, invertible cipher, but
  // its statistical fingerprint is deliberately as close to structureless
  // noise as a reproducible mechanism can get: no period is ever completed
  // within a message this short. Anchors the extreme, "no discernible
  // structure at all" end of the Control/Other class.
  // ---------------------------------------------------------------------
  register({
    id: 'control_other_noise',
    label: 'Control/Other: Seeded Noise Cipher',
    fields: [
      { name: 'seed', label: 'PRNG seed (positive integer)', type: 'number', min: 1, max: 2147483646 },
    ],
    randomKey() {
      const seed = randInt(1, 2147483646);
      return { key: { seed }, values: { seed: String(seed) } };
    },
    keyFromValues(values) {
      const seed = parseInt(values.seed, 10);
      if (!Number.isInteger(seed) || seed < 1) throw new Error('PRNG seed must be a positive integer.');
      return { seed };
    },
    keyInfo(key) { return `seed=${key.seed}`; },
    encrypt(pt, key) {
      const rng = mulberry32(key.seed);
      let out = '';
      for (const ch of pt) { out += numLetter(letterNum(ch) + Math.floor(rng() * 26)); }
      return out;
    },
    decrypt(ct, key) {
      const rng = mulberry32(key.seed);
      let out = '';
      for (const ch of ct) { out += numLetter(letterNum(ch) - Math.floor(rng() * 26)); }
      return out;
    },
  });

  // --- Control/Other: Parity-Class Substitution -------------------------------
  // Two independently-keyed monoalphabetic tables; which one applies at
  // position n is chosen by the parity of popcount(n) - the Thue-Morse
  // sequence, the standard example of a deterministic sequence that never
  // settles into ANY repeating period, however long, while still being
  // exactly reproducible from the position alone. Added after model-10's
  // first Control/Other training run (see model-10/README.md, round 4)
  // found that the Beat Cipher and Seeded Noise Cipher above - both
  // *dynamically evolving* keystreams, deliberately built to look
  // "constantly scrambling" - collapsed almost entirely into the
  // Chaocipher/Solitaire family in the trained classifier (1.5%/1.8%
  // recall), rather than forming their own recognizable class: a real
  // cipher that mixes well is, by design, supposed to look statistically
  // close to noise, and Chaocipher/Solitaire already occupy that region.
  // This mechanism (like Progressive Step Substitution, which *did* survive
  // that round at 95% recall) has no evolving state at all - just a fixed,
  // deterministic switch between two static tables - deliberately staying
  // in the same "no per-letter scrambling" family as the one sub-recipe
  // that worked. control_other_beat and control_other_noise remain
  // registered (they're genuine, correct, invertible ciphers, worth keeping
  // for manual experimentation) but are no longer part of the CSVs
  // model-10 trains its Control/Other class on.
  // ---------------------------------------------------------------------
  function popcountParity(n) {
    let x = n, bits = 0;
    while (x > 0) { bits ^= (x & 1); x >>= 1; }
    return bits;
  }
  register({
    id: 'control_other_parity',
    label: 'Control/Other: Parity-Class Substitution',
    fields: [
      { name: 'keywordA', label: 'Keyword A (table used when popcount(position) is even)', type: 'text', placeholder: 'e.g. GRANITE' },
      { name: 'keywordB', label: 'Keyword B (table used when popcount(position) is odd)', type: 'text', placeholder: 'e.g. VELVET' },
    ],
    randomKey() {
      const words = pickDistinctDictionaryWords(2, 5, 9);
      return { key: { keywordA: words[0], keywordB: words[1] }, values: { keywordA: words[0], keywordB: words[1] } };
    },
    keyFromValues(values) {
      const keywordA = onlyLetters(values.keywordA);
      const keywordB = onlyLetters(values.keywordB);
      validateLength(keywordA, 'Keyword A');
      validateLength(keywordB, 'Keyword B');
      return { keywordA, keywordB };
    },
    keyInfo(key) { return `keywordA=${key.keywordA} keywordB=${key.keywordB}`; },
    encrypt(pt, key) {
      const tableA = keyedAlphabet26(key.keywordA).split('');
      const tableB = keyedAlphabet26(key.keywordB).split('');
      let out = '';
      for (let n = 0; n < pt.length; n++) {
        const table = popcountParity(n) === 0 ? tableA : tableB;
        out += table[letterNum(pt[n])];
      }
      return out;
    },
    decrypt(ct, key) {
      const tableA = keyedAlphabet26(key.keywordA).split('');
      const tableB = keyedAlphabet26(key.keywordB).split('');
      const invA = new Array(26); tableA.forEach((ch, i) => { invA[letterNum(ch)] = i; });
      const invB = new Array(26); tableB.forEach((ch, i) => { invB[letterNum(ch)] = i; });
      let out = '';
      for (let n = 0; n < ct.length; n++) {
        const inv = popcountParity(n) === 0 ? invA : invB;
        out += numLetter(inv[letterNum(ct[n])]);
      }
      return out;
    },
  });

  // ===========================================================================
  // Internal helpers re-exported for the Visualizer (js/visualizer.js), so it
  // can reconstruct exactly the same tables / grids / permutations that
  // encrypt()/decrypt() use, instead of re-implementing (and risking drift
  // from) this logic.
  // ===========================================================================
  global.CipherLib = {
    CIPHERS,
    ALPHABET,
    mod,
    SOLITAIRE_JOKER_A,
    SOLITAIRE_JOKER_B,
    solitaireUnkeyedDeck,
    solitairePassphraseKey,
    solitaireRoundTraced,
    solitaireNextKeystreamValue,
    solitaireCardValue,
    solitaireKeystreamValue,
    solitaireCardName,
    solitaireAdd,
    solitaireSub,
    mirdekVal,
    mirdekInit,
    mirdekKeyPhase,
    mirdekMixPhase,
    mirdekSetup,
    mirdekCountedCut,
    mirdekCountedCutWithTrace,
    mirdekDealAlternating,
    mirdekLetterSearch,
    mirdekDealN,
    letterNum,
    numLetter,
    chaoRotate,
    chaoRemoveInsert,
    chaoStep,
    chaoStepCut,
    moveToFront,
    moveToBack,
    dynSubInit,
    dynSubSwap,
    onlyLetters,
    randInt,
    randChoice,
    shuffled,
    keyedAlphabet26,
    keyedSymbolSequence,
    pickDictionaryWord,
    pickDistinctDictionaryWords,
    pickDistinctLetterWord,
    keywordColumnRanks,
    orderFromRanks,
    rangeArray,
    columnarEncryptRaw,
    columnarDecryptRaw,
    parseTranspositionKey,
    transpositionOrder,
    transpositionKeyInfo,
    periodicOrder,
    fillGridColMajor,
    readGridColMajor,
    rotateGrid90CW,
    rotateGrid90CCW,
    rotatedGridDims,
    applyRotationSpec,
    invertRotationSpec,
    rotationSpecToString,
    parseRotationSpec,
    divisorPairs,
    pickGridDims,
    buildHomophoneTables,
    ENGLISH_FREQ,
    buildPolybiusSquare,
    buildTrifidCube,
    TRIFID_FILLER,
    buildPlayfairGrid,
    playfairDigraphs,
    matVecMul,
    matInverse,
    matDet,
    egcd,
    modInverse,
    ROTOR_WIRING,
    ROTOR_NOTCH,
    REFLECTOR_WIRING,
    buildEnigmaMachine,
    typexReverseWiring,
    buildTypexRotor,
    typexPlugboardMaps,
    buildTypexMachine,
    parseTypexReflectorPairs,
    transcendentalKeyStream,
    lcgKeyStream,
    laggedFibonacciProcess,
    rule30InitialRow,
    rule30Step,
    rule30KeyStream,
  };
})(typeof window !== 'undefined' ? window : globalThis);
