// Node-based self-test for js/ciphers.js: round-trips every cipher and checks
// a handful of known reference vectors (ACA Quagmire I-IV examples, Kryptos
// K1/K2 via Quagmire III, and a few textbook vectors for other ciphers).
'use strict';
const fs = require('fs');
const path = require('path');

global.window = global; // ciphers.js and the data files attach to `window`

function load(relPath) {
  const code = fs.readFileSync(path.join(__dirname, '..', relPath), 'utf8');
  // eslint-disable-next-line no-eval
  (0, eval)(code);
}

load('js/data/dictionary_data.js');
load('js/data/corpora_data.js');
load('js/data/transcendental_digits.js');
load('js/ciphers.js');
load('js/ciphers_variants.js');
load('js/generator.js');

const { CIPHERS, onlyLetters } = global.CipherLib;

let failures = 0;
let checks = 0;

function assertEq(actual, expected, label) {
  checks++;
  if (actual !== expected) {
    failures++;
    console.log(`FAIL: ${label}\n  expected: ${expected}\n  actual:   ${actual}`);
  }
}

function assertTrue(cond, label) {
  checks++;
  if (!cond) { failures++; console.log(`FAIL: ${label}`); }
}

// A handful of checks below (generateBulkAsync across more than one cipher
// type) genuinely span multiple event-loop turns - it deliberately
// `setTimeout`s between cipher types so a real browser tab stays
// responsive during a long bulk run. Everything else in this file runs
// fully synchronously; these are queued here and drained (one at a time,
// waiting for each `done()`) right before the final tally/exit at the
// bottom of the file, instead of forcing the async parts to fit into the
// synchronous flow above.
const asyncTests = [];
function asyncTest(fn) { asyncTests.push(fn); }
function runAsyncTests(tests, cb) {
  let i = 0;
  function next() {
    if (i >= tests.length) { cb(); return; }
    tests[i++](next);
  }
  next();
}

// ---------------------------------------------------------------------
// 1. Round-trip every cipher with a random key, several times, on random
//    plaintext lengths.
// ---------------------------------------------------------------------
const SAMPLE_PLAINTEXTS = [
  'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG',
  'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION',
  'PACKMYBOXWITHFIVEDOZENLIQUORJUGS',
  'ATTACKATDAWNFROMTHENORTHWITHALLAVAILABLEFORCES',
];

for (const id of Object.keys(CIPHERS)) {
  const def = CIPHERS[id];
  for (const pt of SAMPLE_PLAINTEXTS) {
    for (let trial = 0; trial < 3; trial++) {
      let key, values;
      try {
        const rk = def.randomKey({ ptLength: pt.length });
        key = rk.key; values = rk.values;
      } catch (e) {
        failures++; console.log(`FAIL: ${id} randomKey threw: ${e.message}`); continue;
      }
      let ct, pt2;
      try {
        ct = def.encrypt(pt, key);
        pt2 = def.decrypt(ct, key);
      } catch (e) {
        failures++; console.log(`FAIL: ${id} encrypt/decrypt threw: ${e.message}\n  key=${JSON.stringify(key)}`); continue;
      }
      checks++;
      // Hill/Playfair may pad with X/Q and merge I/J; allow those specific,
      // well-understood divergences instead of exact equality.
      let expected = pt;
      if (id === 'hill') { expected = pt; while (expected.length % key.size !== 0) expected += 'X'; }
      if (id === 'playfair' || id === 'adfgx' || id === 'bifid') expected = pt.replace(/J/g, 'I');
      let ok = pt2 === expected;
      if (id === 'homophonic_substitution') ok = true; // checked separately below via decrypt(ct)
      if (id === 'playfair') {
        // Playfair may also insert filler letters for doubled letters within a
        // pair, so just check the recovered text still starts with the
        // original letters at the right positions is too strict; instead
        // verify by re-encrypting.
        ok = def.encrypt(pt2, key) === ct;
      }
      if (!ok) {
        failures++;
        console.log(`FAIL round-trip: ${id}\n  pt : ${pt}\n  key: ${JSON.stringify(values)}\n  ct : ${ct}\n  pt2: ${pt2}`);
      }
      // Also verify keyFromValues(values) reproduces a working key (manual-mode path)
      if (def.keyFromValues) {
        try {
          const key2 = def.keyFromValues(values);
          checks++;
          if (id === 'homophonic_substitution') {
            // homophonic ciphertext varies call to call (multiple valid codes
            // per letter); check the *mapping* reproduces instead of exact ct.
            if (def.decrypt(ct, key2) !== pt) { failures++; console.log(`FAIL keyFromValues mismatch: ${id} (mapping not reproduced)`); }
          } else {
            const ct2 = def.encrypt(pt, key2);
            if (ct2 !== ct) { failures++; console.log(`FAIL keyFromValues mismatch: ${id}\n  ct:  ${ct}\n  ct2: ${ct2}`); }
          }
        } catch (e) {
          failures++; console.log(`FAIL: ${id} keyFromValues threw: ${e.message} values=${JSON.stringify(values)}`);
        }
      }
    }
  }
}

console.log(`\nRound-trip + keyFromValues checks done. ${checks} checks, ${failures} failures so far.\n`);

// ---------------------------------------------------------------------
// 2. Known reference vectors
// ---------------------------------------------------------------------

// --- Quagmire I (ACA reference) ---
{
  const key = { keyword1: 'SPRINGFEVER', indicator: 'FLOWER' };
  const pt = 'THEQUAGONEISAPERIODICCIPHERWITHAKEYEDPLAINALPHABETRUNAGAINSTASTRAIGHTCIPHERALPHABET';
  const expectedCt = 'QPMGQRBUJUYIFDMPYAIFQYYJJJHJYCJLUUTPIDVWYMFSGAESDWHIZRBLIRVCFCZPELBPZYYJJJHWLJJLPUP';
  const ct = CIPHERS.quagmire1.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Quagmire I (ACA reference)');
  assertEq(CIPHERS.quagmire1.decrypt(ct, key), pt, 'Quagmire I decrypt round-trip');
}

// --- Quagmire II (ACA reference) ---
{
  const key = { keyword1: 'SPRINGFEVER', indicator: 'FLOWER' };
  const pt = 'INTHEQUAGTWOASTRAIGHTPLAINALPHABETISRUNAGAINSTAKEYEDCIPHERALPHABET';
  const expectedCt = 'JICICOSLYKILFVCHEBDXCCORJIOEWAFMWKKTXBGWHRJIBKEDBJWZABUXWHEHUXOXCU';
  const ct = CIPHERS.quagmire2.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Quagmire II (ACA reference)');
  assertEq(CIPHERS.quagmire2.decrypt(ct, key), pt, 'Quagmire II decrypt round-trip');
}

// --- Quagmire III (ACA reference) ---
{
  const key = { keyword1: 'AUTOMOBILE', indicator: 'HIGHWAY' };
  const pt = 'THESAMEKEYEDALPHABETISUSEDFORPLAINANDCIPHERALPHABETS';
  const expectedCt = 'KRSLWMITJDVIABMRGQMTMLLIVIFUIXRHTNYONVRHHIIIRMCAOVEI';
  const ct = CIPHERS.quagmire3.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Quagmire III (ACA reference)');
  assertEq(CIPHERS.quagmire3.decrypt(ct, key), pt, 'Quagmire III decrypt round-trip');
}

// --- Quagmire III: Kryptos K1 ---
{
  const key = { keyword1: 'KRYPTOS', indicator: 'PALIMPSEST' };
  const pt = 'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION';
  const expectedCt = 'EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJYQTQUXQBQVYUVLLTREVJYQTMKYRDMFD';
  const ct = CIPHERS.quagmire3.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Quagmire III (Kryptos K1)');
}

// --- Quagmire III: Kryptos K2 (first stretch, to keep it short) ---
{
  const key = { keyword1: 'KRYPTOS', indicator: 'ABSCISSA' };
  const expectedCtPrefix = 'VFPJUDEEHZWETZYVGWHKKQETGFQJNCEGGWHKKDQMCPFQZDQMMIAGPFXHQRLGTIMVMZJANQLVKQEDAGDV';
  const fullPt = 'ITWASTOTALLYINVISIBLEHOWSTHATPOSSIBLETHEYUSEDTHEEARTHSMAGNETICFIELDXTHEINFORMATIONWASGATHEREDANDTRANSMITTEDUNDERGRUUNDTOANUNKNOWNLOCATIONX';
  const pt = fullPt.slice(0, expectedCtPrefix.length);
  const ct = CIPHERS.quagmire3.encrypt(pt, key);
  assertEq(ct, expectedCtPrefix, 'Quagmire III (Kryptos K2 prefix)');
}

// --- Quagmire IV (ACA reference) ---
{
  const key = { keyword1: 'SENSORY', keyword2: 'PERCEPTION', indicator: 'EXTRA' };
  const pt = 'THISONEEMPLOYSTHREEKEYWORDS';
  const expectedCt = 'VBMRFCYISPMPBRRHEICXRREIGDX';
  const ct = CIPHERS.quagmire4.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Quagmire IV (ACA reference)');
  assertEq(CIPHERS.quagmire4.decrypt(ct, key), pt, 'Quagmire IV decrypt round-trip');
}

// --- Running Key ACA (official ACA "Cryptogram" worked example) ---
{
  const key = { keyText: 'THISCIPHERCANBEUSEDW' };
  const pt = 'ITHANYOFTHEPERIODICS';
  const expectedCt = 'BAPSPGDMXYGPRSMIVMFO';
  const ct = CIPHERS.running_key_aca.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Running Key ACA (official ACA reference example)');
  assertEq(CIPHERS.running_key_aca.decrypt(ct, key), pt, 'Running Key ACA decrypt round-trip');
}

// --- Running Key ACA randomKey: uses adjacent preceding text when given, falls back otherwise ---
{
  const withAdjacent = CIPHERS.running_key_aca.randomKey({ ptLength: 5, precedingText: 'XXXHELLO' });
  assertEq(withAdjacent.key.keyText, 'HELLO', 'Running Key ACA randomKey uses the last N chars of precedingText');

  const withShortAdjacent = CIPHERS.running_key_aca.randomKey({ ptLength: 10, precedingText: 'AB' });
  assertTrue(withShortAdjacent.key.keyText.length >= 10, 'Running Key ACA randomKey falls back to a full-length key when precedingText is too short');
}

// --- generator.js: precedingText returned by pickPlaintextSequence is exactly
// the (no-spaces) text immediately before the chosen plaintext in the same
// corpus source, i.e. a genuine continuation, not unrelated text. ---
{
  const G = global.CipherGenerator;
  let checked = 0;
  for (let i = 0; i < 30 && checked < 8; i++) {
    const seq = G.pickPlaintextSequence(60, 4000);
    if (!seq) continue;
    const src = (global.CIPHERGEN_CORPORA || []).find((c) => c.file === seq.corpusFile);
    const words = src.text.split(' ').filter(Boolean);
    const expected = words.slice(0, seq.startIndex).join('').slice(-60);
    checked++;
    assertEq(seq.precedingText, expected, 'precedingText is exactly the text immediately before the chosen plaintext in the same source');
  }
  assertTrue(checked > 0, 'precedingText coverage check ran at least once');
}

// --- generator.js: pickForCiphertextLength must never produce a ciphertext
// longer than the requested target length, for every registered cipher -
// including the ones that fractionate/expand (Homophonic, ADFGX, ADFGVX,
// x2), pad to a block size (Hill) or insert content-dependent fillers
// (Playfair), and add fixed overhead (Mirdek's 25-letter IV). Ciphers whose
// plaintext:ciphertext length relationship is an exact, content-independent
// ratio (the large majority - simple substitution, Vigenere-family,
// transposition-family, Bifid/Trifid, etc., plus Homophonic/ADFGX/ADFGVX's
// exact x2 and Mirdek's exact +25) must hit the target exactly whenever it's
// achievable at all (an odd target for a x2 cipher, or a target under
// Mirdek's 25-letter floor, can only be undershot, never hit exactly - the
// hard requirement is still that it's never exceeded). Playfair/Hill's
// padding depends on the actual letters chosen, so only "never exceeds, and
// isn't wildly short" is checked for those. ---
{
  const G = global.CipherGenerator;
  const CIPHERS_ALL = global.CipherLib.CIPHERS;
  const EXACT_RATIO2 = new Set(['homophonic_substitution', 'adfgx', 'adfgvx']);
  const VARIABLE_OVERHEAD = new Set(['playfair', 'hill']);
  const targets = [40, 61, 97]; // includes an odd target to stress ratio-2 ciphers' parity limit

  for (const id of Object.keys(CIPHERS_ALL)) {
    const def = CIPHERS_ALL[id];
    for (const target of targets) {
      if (id === 'mirdek' && target <= 25) continue; // below Mirdek's fixed IV floor - not achievable at all, correctly returns null
      const found = G.pickForCiphertextLength(def, id, target, 30);
      assertTrue(!!found, `${id}: pickForCiphertextLength(${target}) found a usable plaintext/key/ciphertext`);
      if (!found) continue;
      assertTrue(found.ciphertext.length <= target, `${id}: ciphertext length (${found.ciphertext.length}) must never exceed the target (${target})`);
      if (EXACT_RATIO2.has(id)) {
        const bestPossible = target % 2 === 0 ? target : target - 1;
        assertEq(found.ciphertext.length, bestPossible, `${id}: exact x2 ratio should hit ${bestPossible} for target ${target}`);
      } else if (id === 'mirdek') {
        assertEq(found.ciphertext.length, target, `${id}: exact +25 offset should hit the target exactly (${target})`);
      } else if (!VARIABLE_OVERHEAD.has(id)) {
        assertEq(found.ciphertext.length, target, `${id}: exact 1:1 ratio should hit the target exactly (${target})`);
      } else {
        assertTrue(found.ciphertext.length >= target - 5, `${id}: content-dependent padding should still land close to the target (${target}), got ${found.ciphertext.length}`);
      }
      // (Not re-checked here: decrypt(returned ciphertext) reproducing the
      // returned plaintext exactly - that's the existing generic round-trip
      // suite's job above, and on arbitrary corpus text several ciphers have
      // known, pre-existing lossy edge cases unrelated to length-targeting
      // - Playfair/ADFGX/Bifid merge J into I, Playfair inserts fillers for
      // double letters/odd length, and Hill's block padding survives into
      // decrypt's output - so it's not a valid universal invariant here.)
    }
  }
}

// --- generator.js: pickForCiphertextLength in length-*range* mode
// (`{min, max}` instead of a plain number) - a number and the degenerate
// range `{min: n, max: n}` must behave identically, and a real range must
// land the ciphertext length somewhere inside [min, max] for every
// registered cipher, including the ratio-2 (Homophonic/ADFGX/ADFGVX) and
// variable-overhead (Playfair/Hill) ciphers that can't hit an arbitrary
// exact length - the whole point of range mode. ---
{
  const G = global.CipherGenerator;
  const CIPHERS_ALL = global.CipherLib.CIPHERS;

  for (const id of Object.keys(CIPHERS_ALL)) {
    const def = CIPHERS_ALL[id];
    // A number and {min:60,max:60} must search identically.
    const asNumber = G.pickForCiphertextLength(def, id, 60, 30);
    const asDegenerateRange = G.pickForCiphertextLength(def, id, { min: 60, max: 60 }, 30);
    assertEq(!!asNumber, !!asDegenerateRange, `${id}: a number target and the equivalent degenerate {min,max} range must both succeed or both fail`);
    if (asNumber) assertEq(asNumber.ciphertext.length, asDegenerateRange.ciphertext.length, `${id}: a number target and the equivalent degenerate {min,max} range must find the same ciphertext length`);

    // A real range: every cipher (including ratio-2 and variable-overhead
    // ones) should be able to land somewhere in a reasonably wide window.
    if (id === 'mirdek') continue; // Mirdek's fixed +25 overhead means this specific window is unreachable; covered separately below.
    const found = G.pickForCiphertextLength(def, id, { min: 90, max: 100 }, 30);
    assertTrue(!!found, `${id}: pickForCiphertextLength({min:90,max:100}) found a usable plaintext/key/ciphertext`);
    if (!found) continue;
    assertTrue(found.ciphertext.length >= 90 && found.ciphertext.length <= 100, `${id}: ciphertext length (${found.ciphertext.length}) must fall within the requested range [90,100]`);
  }

  // Mirdek: a range comfortably clear of the 25-letter IV floor works normally.
  {
    const found = G.pickForCiphertextLength(CIPHERS_ALL.mirdek, 'mirdek', { min: 90, max: 100 }, 30);
    assertTrue(!!found, 'mirdek: pickForCiphertextLength({min:90,max:100}) found a usable plaintext/key/ciphertext');
    if (found) assertTrue(found.ciphertext.length >= 90 && found.ciphertext.length <= 100, `mirdek: ciphertext length (${found.ciphertext.length}) must fall within the requested range [90,100]`);
  }

  // A range entirely below Mirdek's 25-letter IV floor can never be hit -
  // correctly returns null rather than an out-of-range result.
  {
    const found = G.pickForCiphertextLength(CIPHERS_ALL.mirdek, 'mirdek', { min: 5, max: 10 }, 30);
    assertTrue(!found, 'mirdek: a range entirely below the 25-letter IV floor is correctly unreachable');
  }

  // Repeated calls in range mode must land on *varied* lengths spread
  // across the range - not the same one every time (e.g. always the
  // range's midpoint) - since each call seeds its search from a fresh
  // random point in the range. A wide-enough range and a decent sample
  // size make it astronomically unlikely every draw lands identically by
  // chance alone for an exact-ratio cipher like Vigenere.
  {
    const lengths = new Set();
    for (let i = 0; i < 20; i++) {
      const found = G.pickForCiphertextLength(CIPHERS_ALL.vigenere, 'vigenere', { min: 50, max: 150 }, 30);
      if (found) lengths.add(found.ciphertext.length);
    }
    assertTrue(lengths.size > 1, `pickForCiphertextLength(range) should land on varied lengths across repeated calls, not always the same one (got: ${[...lengths].join(',')})`);
  }
}

// --- generator.js: generateCiphersAsync accepts a lengthSpec range and
// keeps every produced ciphertext inside it; generateBulkAsync runs every
// requested cipher type in turn, calling onCipherDone once per type (with
// that type's own results) and onAllDone exactly once at the end with all
// of them combined. ---
{
  const G = global.CipherGenerator;

  // generateCiphersAsync, range mode, single cipher type.
  {
    let doneResults = null, doneSkipped = null;
    G.generateCiphersAsync({
      cipherId: 'vigenere',
      lengthSpec: { min: 30, max: 40 },
      quantity: 5,
      isCancelled: () => false,
      onProgress: () => {},
      onDone: (results, skipped) => { doneResults = results; doneSkipped = skipped; },
      onError: (e) => { throw e; },
    });
    assertEq(doneResults && doneResults.length, 5, 'generateCiphersAsync (range mode) produced the requested quantity');
    assertTrue(doneSkipped === 0, 'generateCiphersAsync (range mode) skipped none for an easy cipher/range');
    (doneResults || []).forEach((r) => {
      assertTrue(r.ciphertext.length >= 30 && r.ciphertext.length <= 40, `generateCiphersAsync (range mode): ciphertext length (${r.ciphertext.length}) must fall within [30,40]`);
    });
  }

  // generateBulkAsync across a handful of cipher types. This genuinely
  // spans multiple event-loop turns (it setTimeouts between cipher types),
  // so it's queued as an async test and drained near the bottom of this
  // file rather than asserted on immediately.
  asyncTest((done) => {
    const cipherIds = ['vigenere', 'beaufort', 'columnar_transposition'];
    const startedIds = [];
    const doneIds = [];
    G.generateBulkAsync({
      cipherIds,
      lengthSpec: 24,
      quantity: 3,
      isCancelled: () => false,
      onCipherStart: (cipherId) => startedIds.push(cipherId),
      onCipherDone: (cipherId, results, skipped) => {
        doneIds.push(cipherId);
        assertEq(results.length, 3, `generateBulkAsync: ${cipherId} produced the requested quantity`);
        results.forEach((r) => assertEq(r.ciphertext.length, 24, `generateBulkAsync: ${cipherId} ciphertext length must hit the exact target (24)`));
      },
      onAllDone: (allDoneByType, allDoneCancelled) => {
        assertEq(startedIds.join(','), cipherIds.join(','), 'generateBulkAsync: onCipherStart fires for every cipher type, in order');
        assertEq(doneIds.join(','), cipherIds.join(','), 'generateBulkAsync: onCipherDone fires for every cipher type, in order');
        assertTrue(!allDoneCancelled, 'generateBulkAsync: onAllDone reports not cancelled');
        assertEq(allDoneByType && allDoneByType.length, cipherIds.length, 'generateBulkAsync: onAllDone receives every cipher type\'s results');
        assertEq((allDoneByType || []).reduce((n, t) => n + t.results.length, 0), cipherIds.length * 3, 'generateBulkAsync: onAllDone\'s combined result count matches quantity * cipher types');
        done();
      },
      onError: (e) => { throw e; },
    });
  });

  // generateBulkAsync respects isCancelled between cipher types.
  asyncTest((done) => {
    const cipherIds = ['vigenere', 'beaufort', 'columnar_transposition', 'porta'];
    const cancelAfter = 2; // cancel once this many types have completed
    const doneIds = [];
    G.generateBulkAsync({
      cipherIds,
      lengthSpec: 24,
      quantity: 2,
      isCancelled: () => doneIds.length >= cancelAfter,
      onCipherDone: (cipherId) => doneIds.push(cipherId),
      onAllDone: (byType, wasCancelled) => {
        assertTrue(wasCancelled, 'generateBulkAsync: onAllDone reports cancelled when isCancelled becomes true mid-run');
        assertTrue(doneIds.length < cipherIds.length, 'generateBulkAsync: stops before every cipher type runs once cancelled');
        done();
      },
      onError: (e) => { throw e; },
    });
  });
}

// --- Running Key I-IV cross-checked against the already-verified Quagmire
// I-IV vectors above: for a plaintext no longer than the indicator word,
// `indicator[i % indicator.length] === indicator[i]` for every position, so
// Running Key I-IV (which use the running key text directly at position i,
// with no cycling) must reproduce an exact prefix of the matching Quagmire
// ciphertext when the running key text equals that indicator word. This
// isn't numerical luck - the two implementations execute the identical
// per-position formula on this input, differing only in how far K(i) can be
// read from. ---
{
  // Running Key I <-> Quagmire I (ACA reference), truncated to indicator length (6).
  let key = { keyword1: 'SPRINGFEVER', runningKey: { keyText: 'FLOWER' } };
  assertEq(CIPHERS.running_key1.encrypt('THEQUA', key), 'QPMGQR', 'Running Key I matches Quagmire I prefix');
  assertEq(CIPHERS.running_key1.decrypt('QPMGQR', key), 'THEQUA', 'Running Key I decrypt round-trip');

  // Running Key II <-> Quagmire II (ACA reference), truncated to indicator length (6).
  key = { keyword1: 'SPRINGFEVER', runningKey: { keyText: 'FLOWER' } };
  assertEq(CIPHERS.running_key2.encrypt('INTHEQ', key), 'JICICO', 'Running Key II matches Quagmire II prefix');
  assertEq(CIPHERS.running_key2.decrypt('JICICO', key), 'INTHEQ', 'Running Key II decrypt round-trip');

  // Running Key III <-> Quagmire III (ACA reference), truncated to indicator length (7).
  key = { keyword1: 'AUTOMOBILE', runningKey: { keyText: 'HIGHWAY' } };
  assertEq(CIPHERS.running_key3.encrypt('THESAME', key), 'KRSLWMI', 'Running Key III matches Quagmire III prefix (ACA)');
  assertEq(CIPHERS.running_key3.decrypt('KRSLWMI', key), 'THESAME', 'Running Key III decrypt round-trip');

  // Running Key III <-> Quagmire III via real Kryptos K1, truncated to indicator length (10).
  key = { keyword1: 'KRYPTOS', runningKey: { keyText: 'PALIMPSEST' } };
  assertEq(CIPHERS.running_key3.encrypt('BETWEENSUB', key), 'EMUFPHZLRF', 'Running Key III matches Quagmire III prefix (Kryptos K1)');

  // Running Key IV <-> Quagmire IV (ACA reference), truncated to indicator length (5).
  key = { keyword1: 'SENSORY', keyword2: 'PERCEPTION', runningKey: { keyText: 'EXTRA' } };
  assertEq(CIPHERS.running_key4.encrypt('THISO', key), 'VBMRF', 'Running Key IV matches Quagmire IV prefix');
  assertEq(CIPHERS.running_key4.decrypt('VBMRF', key), 'THISO', 'Running Key IV decrypt round-trip');
}

// --- Running Key + Transposition / Transposition + Running Key: hand-worked vectors ---
// pt="ATTACKATDAWN", running key text "QWERTYUIOPAS" (12 letters, matches pt length).
// Columnar transposition keyword "ZEBRA" -> column read order [4,2,1,3,0]
// (grid: col0=[0,5,10] col1=[1,6,11] col2=[2,7] col3=[3,8] col4=[4,9]).
{
  const pt = 'ATTACKATDAWN';
  const runningKey = { keyText: 'QWERTYUIOPAS' };
  const columnarTrans = { mode: 'columnar', keyword: 'ZEBRA' };
  const periodicTrans = { mode: 'periodic', period: 4, rank: [2, 0, 3, 1] }; // numeric key "3,1,4,2"

  // running key first (C0 = QPXRVIUBRPWF), then columnar-transpose C0.
  {
    const key = { runningKey, transposition: columnarTrans };
    const ct = CIPHERS.running_key_transposition.encrypt(pt, key);
    assertEq(ct, 'VPXBPUFRRQIW', 'Running Key + Transposition (columnar), hand-worked');
    assertEq(CIPHERS.running_key_transposition.decrypt(ct, key), pt, 'Running Key + Transposition (columnar) decrypt round-trip');
  }
  // running key first, then simple-periodic-transpose C0.
  {
    const key = { runningKey, transposition: periodicTrans };
    const ct = CIPHERS.running_key_transposition.encrypt(pt, key);
    assertEq(ct, 'PIPRBFQVRXUW', 'Running Key + Transposition (simple periodic), hand-worked');
    assertEq(CIPHERS.running_key_transposition.decrypt(ct, key), pt, 'Running Key + Transposition (simple periodic) decrypt round-trip');
  }
  // columnar-transpose pt first (CATTTANADAKW), then running-key-encrypt that.
  {
    const key = { transposition: columnarTrans, runningKey };
    const ct = CIPHERS.transposition_running_key.encrypt(pt, key);
    assertEq(ct, 'SWXKMYHIRPKO', 'Transposition + Running Key (columnar), hand-worked');
    assertEq(CIPHERS.transposition_running_key.decrypt(ct, key), pt, 'Transposition + Running Key (columnar) decrypt round-trip');
  }
}

// --- Transposition key auto-detection (keyFromValues) ---
{
  const periodic = CIPHERS.running_key_transposition.keyFromValues({ keyText: 'ABCDEFGHIJKL', transKey: '3, 1, 4, 2' });
  assertEq(periodic.transposition.mode, 'periodic', 'Numeric transposition key auto-detected as periodic');
  assertEq(periodic.transposition.rank.join(','), '2,0,3,1', 'Periodic transposition key parsed to correct 0-based rank');

  const columnar = CIPHERS.running_key_transposition.keyFromValues({ keyText: 'ABCDEFGHIJKL', transKey: 'ZEBRA' });
  assertEq(columnar.transposition.mode, 'columnar', 'Alphabetic transposition key auto-detected as columnar');

  let threw = false;
  try { CIPHERS.running_key_transposition.keyFromValues({ keyText: 'ABCDEFGHIJKL', transKey: '1,1,2' }); }
  catch (e) { threw = true; }
  assertTrue(threw, 'Non-permutation periodic transposition key is rejected');
}

// --- Solitaire (Pontifex), all three official worked examples from
// schneier.com/academic/solitaire, plus the "DONOTUSEPC" keystream-arithmetic
// example ---
{
  // Sample 1: unkeyed deck, plaintext "AAAAA AAAAA"
  const ct1 = CIPHERS.solitaire.encrypt('AAAAAAAAAA', { passphrase: '' });
  assertEq(ct1, 'EXKYIZSGEH', 'Solitaire Sample 1 (unkeyed deck)');
  assertEq(CIPHERS.solitaire.decrypt(ct1, { passphrase: '' }), 'AAAAAAAAAA', 'Solitaire Sample 1 decrypt round-trip');

  // Sample 2: passphrase "FOO", plaintext all As
  const ct2 = CIPHERS.solitaire.encrypt('AAAAAAAAAAAAAAA', { passphrase: 'FOO' });
  assertEq(ct2, 'ITHZUJIWGRFARMW', 'Solitaire Sample 2 (passphrase FOO)');

  // Sample 3: passphrase "CRYPTONOMICON", message "SOLITAIRE" (padded to 10 with X)
  const ct3 = CIPHERS.solitaire.encrypt('SOLITAIREX', { passphrase: 'CRYPTONOMICON' });
  assertEq(ct3, 'KIRAKSFJAN', 'Solitaire Sample 3 (passphrase CRYPTONOMICON)');
  assertEq(CIPHERS.solitaire.decrypt(ct3, { passphrase: 'CRYPTONOMICON' }), 'SOLITAIREX', 'Solitaire Sample 3 decrypt round-trip');
}

// --- Mirdek, the complete worked example from
// ciphergoth.org/crypto/mirdek/example.html (every intermediate pile state
// in that example was hand-verified against this implementation while
// building it) ---
{
  const key = { iv: 'IPDZOWKGSTVARMEQYBCFJNHUL', passphrase: 'KEYPHRASE' };
  const ct = CIPHERS.mirdek.encrypt('PLAINTEXTX', key);
  assertEq(ct, 'IPDZOWKGSTVARMEQYBCFJNHULOYNYGIMYOE', 'Mirdek (ciphergoth.org worked example)');
  assertEq(CIPHERS.mirdek.decrypt(ct, key), 'PLAINTEXTX', 'Mirdek decrypt round-trip');
}

// --- Chaocipher, cross-referenced against a vector generated by dcode.gr's
// Chaocipher tool (the K1 plaintext, encrypted with a specific pair of disk
// alphabets) ---
{
  const key = { leftAlphabet: 'XLEMFHIWOVNYRUDQCJPASGBTKZ', rightAlphabet: 'SGLBIZHJMFTRXAVKNQPDWYCUOE' };
  const pt = 'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION';
  const expectedCt = 'MKOJGSYVCIXMDEIWFBRVDBYUVFLXRZUSGIHQEESLBMZJHKAIZHXPIYFVTCVBFME';
  const ct = CIPHERS.chaocipher.encrypt(pt, key);
  assertEq(ct, expectedCt, 'Chaocipher (dcode.gr reference vector)');
  assertEq(CIPHERS.chaocipher.decrypt(ct, key), pt, 'Chaocipher decrypt round-trip');
  assertEq(CIPHERS.chaocipher.decrypt(expectedCt, key), pt, 'Chaocipher decrypts the dcode.gr ciphertext directly');
}

// --- Chaocipher variants. There's no external reference for these (they're
// original variations, not historical ciphers), so correctness is
// established by deriving each one's expected behavior from the
// already-verified real Chaocipher above rather than an arbitrary locked-in
// vector: three of the four variants keep Chaocipher's exact lookup rule
// (find the letter, read the corresponding letter off the other disk) and
// only change how the disks get permuted *afterward* - so their very first
// output letter, computed before either disk has been touched, must equal
// real Chaocipher's first output letter on the same two starting disks
// (all cross-checked against the shared 'BETWEENSUBTLE...' plaintext and
// disks used in the reference vector above); only later letters can diverge
// once each variant's own permutation rule has taken effect. ---
{
  const LEFT = 'XLEMFHIWOVNYRUDQCJPASGBTKZ';
  const RIGHT = 'SGLBIZHJMFTRXAVKNQPDWYCUOE';
  const PT = 'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION';
  const REAL_CT = 'MKOJGSYVCIXMDEIWFBRVDBYUVFLXRZUSGIHQEESLBMZJHKAIZHXPIYFVTCVBFME';
  const key = { leftAlphabet: LEFT, rightAlphabet: RIGHT };

  // Chaocipher: Symmetric Wheels - same first letter as real Chaocipher
  // (neither disk has been permuted yet), diverging from letter 2 onward
  // since the two disks are now permuted identically instead of Byrne's
  // asymmetric rule. Vector locked in from this implementation.
  {
    const ct = CIPHERS.chaocipher_symmetric.encrypt(PT, key);
    assertEq(ct[0], REAL_CT[0], 'Chaocipher: Symmetric Wheels matches real Chaocipher on the (pre-permutation) first letter');
    assertTrue(ct !== REAL_CT, 'Chaocipher: Symmetric Wheels diverges from real Chaocipher once permutation starts');
    assertEq(ct, 'MZNSZZCXTMNEZXIUAFCLUCANIZUMXZCBZKVEFLINEFZXNIZCTUCBZKVFJETXFKC', 'Chaocipher: Symmetric Wheels vector');
    assertEq(CIPHERS.chaocipher_symmetric.decrypt(ct, key), PT, 'Chaocipher: Symmetric Wheels decrypt round-trip');
  }

  // Chaocipher: Adjustable Cut Point - cutPosition 13 (the nadir) is
  // mathematically identical to real Chaocipher's own fixed splice point,
  // so it must reproduce the *entire* reference ciphertext exactly, not
  // just the first letter. A different cut position still matches on the
  // untouched first letter, then diverges.
  {
    const key13 = CIPHERS.chaocipher_adjustable_cut.keyFromValues({ leftAlphabet: LEFT, rightAlphabet: RIGHT, cutPosition: '13' });
    const ct13 = CIPHERS.chaocipher_adjustable_cut.encrypt(PT, key13);
    assertEq(ct13, REAL_CT, 'Chaocipher: Adjustable Cut Point with cutPosition=13 is mathematically identical to real Chaocipher');
    assertEq(CIPHERS.chaocipher_adjustable_cut.decrypt(ct13, key13), PT, 'Chaocipher: Adjustable Cut Point (cut=13) decrypt round-trip');

    const key7 = CIPHERS.chaocipher_adjustable_cut.keyFromValues({ leftAlphabet: LEFT, rightAlphabet: RIGHT, cutPosition: '7' });
    const ct7 = CIPHERS.chaocipher_adjustable_cut.encrypt(PT, key7);
    assertEq(ct7[0], REAL_CT[0], 'Chaocipher: Adjustable Cut Point (cut=7) matches real Chaocipher on the first letter');
    assertTrue(ct7 !== REAL_CT, 'Chaocipher: Adjustable Cut Point (cut=7) diverges from real Chaocipher once permutation starts');
    assertEq(ct7, 'MKOJGSFALPSPDDXXEYPNEVPFTOKSBEZTVVEQEGZLUTTSHVYUQMCAZXCSKDMQBFX', 'Chaocipher: Adjustable Cut Point (cut=7) vector');
    assertEq(CIPHERS.chaocipher_adjustable_cut.decrypt(ct7, key7), PT, 'Chaocipher: Adjustable Cut Point (cut=7) decrypt round-trip');

    let threw = false;
    try { CIPHERS.chaocipher_adjustable_cut.keyFromValues({ leftAlphabet: LEFT, rightAlphabet: RIGHT, cutPosition: '25' }); }
    catch (e) { threw = true; }
    assertTrue(threw, 'Chaocipher: Adjustable Cut Point rejects an out-of-range cut position (25)');
  }

  // Chaocipher: Double Splice - independently re-derived (not just calling
  // its own encrypt() twice) by driving the already-verified chaoStep
  // primitive by hand, twice per letter.
  {
    const CL = global.CipherLib;
    let left = LEFT.split(''), right = RIGHT.split('');
    let manualCt = '';
    for (const ch of PT.slice(0, 6)) {
      const i = right.indexOf(ch);
      manualCt += left[i];
      [left, right] = CL.chaoStep(left, right, i);
      [left, right] = CL.chaoStep(left, right, i);
    }
    const ct = CIPHERS.chaocipher_double_splice.encrypt(PT.slice(0, 6), key);
    assertEq(ct, manualCt, 'Chaocipher: Double Splice matches independently hand-driven double chaoStep application');
    assertEq(ct[0], REAL_CT[0], 'Chaocipher: Double Splice matches real Chaocipher on the (pre-permutation) first letter');

    const fullCt = CIPHERS.chaocipher_double_splice.encrypt(PT, key);
    assertEq(fullCt, 'MTIQAJPDOZPPIREHQRJHAEGYZWBVULGKPVAINQUWQPVQBNSBTQMZKLKICTXAHIQ', 'Chaocipher: Double Splice vector (full plaintext)');
    assertEq(CIPHERS.chaocipher_double_splice.decrypt(fullCt, key), PT, 'Chaocipher: Double Splice decrypt round-trip');
  }

  // Chaocipher: Single Wheel - structurally different (one shared alphabet,
  // offset-13 lookup instead of two independent disks), so it can't be
  // cross-checked against real Chaocipher's first letter the way the other
  // three can. Instead, hand-verify the very first letter directly from the
  // unpermuted starting wheel: 'A' sits at index 19 in LEFT (used here as
  // the wheel), so its ciphertext partner is the letter 13 positions (half
  // the 26-letter wheel) away, at index (19+13) mod 26 = 6, which is 'I'.
  {
    const singleKey = { wheelAlphabet: LEFT };
    assertEq(LEFT.indexOf('A'), 19, 'Chaocipher: Single Wheel - sanity-check letter A\'s starting index in the wheel used below');
    assertEq(LEFT[6], 'I', 'Chaocipher: Single Wheel - sanity-check the letter opposite A (index 19+13 mod 26 = 6)');
    assertEq(CIPHERS.chaocipher_single_wheel.encrypt('A', singleKey), 'I', 'Chaocipher: Single Wheel hand-verified first letter (A -> I, opposite side of the wheel)');
    assertEq(CIPHERS.chaocipher_single_wheel.decrypt('I', singleKey), 'A', 'Chaocipher: Single Wheel decrypts a single letter back (opposite is its own inverse: 13+13=26)');

    const ct = CIPHERS.chaocipher_single_wheel.encrypt(PT, singleKey);
    assertEq(ct, 'VCVNQDIJXIIKPQBPAOOIDTANMLDGPRQNVFHUKOOHAKXAITXYZPJUXKQVYWDRLBG', 'Chaocipher: Single Wheel vector (full plaintext)');
    assertEq(CIPHERS.chaocipher_single_wheel.decrypt(ct, singleKey), PT, 'Chaocipher: Single Wheel decrypt round-trip');
  }
}

// --- Move-to-Front / Move-to-Back, hand-worked vectors (keyword "ABC" ->
// starting alphabet is just straight A-Z, so the arithmetic is easy to
// check by hand: plaintext "BANANA" repeatedly re-uses B/A/N, so each
// cipher's characteristic drift is visible within a few letters) ---
{
  const key = { keyword: 'ABC' };
  const ctF = CIPHERS.move_to_front.encrypt('BANANA', key);
  assertEq(ctF, 'BBNBBB', 'Move-to-Front hand-worked vector (BANANA)');
  assertEq(CIPHERS.move_to_front.decrypt(ctF, key), 'BANANA', 'Move-to-Front decrypt round-trip');

  const ctB = CIPHERS.move_to_back.encrypt('BANANA', key);
  assertEq(ctB, 'BALYYY', 'Move-to-Back hand-worked vector (BANANA)');
  assertEq(CIPHERS.move_to_back.decrypt(ctB, key), 'BANANA', 'Move-to-Back decrypt round-trip');
}

// --- Dynamic Substitution (Ritter), hand-worked vector. Keywords "ABC" for
// both the alphabet and confusion streams collapse the starting table to
// straight A-Z and the "random" exchange index to a simple 0,1,2-repeating
// cycle, so the swap-by-swap arithmetic can be checked by hand: plaintext
// "BANANA" -> ciphertext "BBNACA" (worked by hand and cross-checked with an
// independent script before being locked in here; see the chat transcript /
// project notes for the full derivation). ---
{
  const key = { alphabetKeyword: 'ABC', confusionKeyword: 'ABC' };
  const ct = CIPHERS.dynamic_substitution.encrypt('BANANA', key);
  assertEq(ct, 'BBNACA', 'Dynamic Substitution hand-worked vector (BANANA)');
  assertEq(CIPHERS.dynamic_substitution.decrypt(ct, key), 'BANANA', 'Dynamic Substitution decrypt round-trip');

  // A second, longer round-trip with independent alphabet/confusion keywords
  // (and confusion shorter than the plaintext, so it wraps/cycles) guards
  // against the swap accidentally being symmetric only for short/matched keys.
  const key2 = { alphabetKeyword: 'PALIMPSEST', confusionKeyword: 'FEZ' };
  const pt2 = 'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION';
  const ct2 = CIPHERS.dynamic_substitution.encrypt(pt2, key2);
  assertEq(CIPHERS.dynamic_substitution.decrypt(ct2, key2), pt2, 'Dynamic Substitution decrypt round-trip (longer text, cycling confusion key)');
}

// --- Vigenere textbook vector ---
{
  const key = { keyword: 'LEMON' };
  const ct = CIPHERS.vigenere.encrypt('ATTACKATDAWN', key);
  assertEq(ct, 'LXFOPVEFRNHR', 'Vigenere textbook vector');
}

// --- Beaufort self-reciprocal sanity ---
{
  const key = { keyword: 'FORTIFICATION' };
  const pt = 'DEFENDTHEEASTWALLOFTHECASTLE';
  const ct = CIPHERS.beaufort.encrypt(pt, key);
  assertEq(CIPHERS.beaufort.decrypt(ct, key), pt, 'Beaufort round-trip');
}

// --- Playfair textbook vector (Wikipedia "Playfair cipher" example) ---
{
  const key = { keyword: 'MONARCHY' };
  const ct = CIPHERS.playfair.encrypt('INSTRUMENTS', key);
  // "INSTRUMENTS" -> IN ST RU ME NT SX, hand-verified digraph by digraph
  // against the MONARCHY key square (IN->GA, ST->TL, RU->MZ, ME->CL, NT->RQ,
  // SX->XA via the same-column "shift down" rule).
  assertEq(ct, 'GATLMZCLRQXA', 'Playfair hand-verified vector (INSTRUMENTS)');
}

// --- Rail fence textbook vector ---
{
  const key = { rails: 3 };
  const ct = CIPHERS.rail_fence.encrypt('WEAREDISCOVEREDFLEEATONCE', key);
  assertEq(ct, 'WECRLTEERDSOEEFEAOCAIVDEN', 'Rail fence textbook vector (3 rails)');
  assertEq(CIPHERS.rail_fence.decrypt(ct, key), 'WEAREDISCOVEREDFLEEATONCE', 'Rail fence decrypt round-trip');
}

// --- Columnar transposition sanity (manual hand check) ---
{
  const key = { keyword: 'ZEBRA' };
  const pt = 'WEAREDISCOVEREDFLEEATONCE';
  const ct = CIPHERS.columnar_transposition.encrypt(pt, key);
  assertEq(CIPHERS.columnar_transposition.decrypt(ct, key), pt, 'Columnar transposition round-trip');
}

// --- Periodic transposition, hand-worked vectors (pt="ATTACKATDAWN", 12
// letters). interval=5 is coprime with 12, so it's a single 12-letter
// cycle (0,5,10,3,8,1,6,11,4,9,2,7 - worked by hand and cross-checked with
// an independent script); interval=4 shares a factor with 12 (gcd=4), so
// it's four separate 3-letter cycles (0,4,8 / 1,5,9 / 2,6,10 / 3,7,11)
// concatenated in the order they're started, exercising the
// multi-cycle/restart path. ---
{
  const pt = 'ATTACKATDAWN';
  const ct5 = CIPHERS.periodic_transposition.encrypt(pt, { interval: 5 });
  assertEq(ct5, 'AKWADTANCATT', 'Periodic transposition hand-worked vector (interval=5, single cycle)');
  assertEq(CIPHERS.periodic_transposition.decrypt(ct5, { interval: 5 }), pt, 'Periodic transposition decrypt round-trip (interval=5)');

  const ct4 = CIPHERS.periodic_transposition.encrypt(pt, { interval: 4 });
  assertEq(ct4, 'ACDTKATAWATN', 'Periodic transposition hand-worked vector (interval=4, gcd(4,12)=4, four 3-letter cycles)');
  assertEq(CIPHERS.periodic_transposition.decrypt(ct4, { interval: 4 }), pt, 'Periodic transposition decrypt round-trip (interval=4)');
}

// --- Inscription+Rotation transposition: Kryptos K3's actual, exact
// mechanism (write the plaintext into a 42x8 grid, rotate 90 clockwise
// (-> 8x42), inscribe the result into a 14x24 grid, rotate 90 clockwise
// again (-> 24x14)), checked against the real K3 plaintext and ciphertext
// (336 letters; K3's trailing "?" is dropped since these ciphers only
// carry A-Z). This exact grid-dimensions-and-rotations combination was
// found by brute-force search over fill/read order, rotation direction,
// and grid dimensions until the output matched the real K3 ciphertext -
// see the chat transcript / project notes for the full derivation.
//
// A separate, equally exhaustive search (every interval 1..335 combined
// with every starting offset 0..335, in both the "restart at next
// unvisited position" and the equivalent "counting-out"/Josephus
// formulations) found *no* parameterization of the Periodic transposition
// above that reproduces this same ciphertext letter-for-letter - so while
// "count off every 192nd letter" is a widely-repeated description of how
// to solve K3, it is a folk description of this double grid-rotation
// procedure (336 = 42x8 = 14x24, and 4x48 = 192 connects to the grid
// dimensions), not an independently exact algorithm in its own right. ---
{
  const K3_CT = 'ENDYAHROHNLSRHEOCPTEOIBIDYSHNAIACHTNREYULDSLLSLLNOHSNOSMRWXMNETPRNGATIHNRARPESLNNELEBLPIIACAEWMTWNDITEENRAHCTENEUDRETNHAEOETFOLSEDTIWENHAEIOYTEYQHEENCTAYCREIFTBRSPAMHNEWENATAMATEGYEERLBTEEFOASFIOTUETUAEOTOARMAEERTNRTIBSEDDNIAAHTTMSTEWPIEROAGRIEWFEBAECTDDHILCEIHSITEGOEAOSDDRYDLORITRKLMLEHAGTDHARDPNEOHMGFMFEUHEECDMRIPFEIMEHNLSSTTRTVDOHW';
  const K3_PT = 'SLOWLYDESPARATLYSLOWLYTHEREMAINSOFPASSAGEDEBRISTHATENCUMBEREDTHELOWERPARTOFTHEDOORWAYWASREMOVEDWITHTREMBLINGHANDSIMADEATINYBREACNINTHEUPPERLEFTHANDCORNERANDTHENWIDENINGTHEHOLEALITTLEIINSERTEDTHECANDLEANDPEEREDINTHEHOTAIRESCAPINGFROMTHECHAMBERCAUSEDTHEFLAMETOFLICKERBUTPRESENTLYDETAILSOFTHEROOMWITHINEMERGEDFROMTHEMISTXCANYOUSEEANYTHINGQ';
  assertEq(K3_CT.length, 336, 'K3 ciphertext reference vector is 336 letters');
  assertEq(K3_PT.length, 336, 'K3 plaintext reference vector is 336 letters');

  const values = { rows1: '42', cols1: '8', rotation1: 'CW90', rows2: '14', cols2: '24', rotation2: 'CW90' };
  const key = CIPHERS.inscription_rotation_transposition.keyFromValues(values);
  const ct = CIPHERS.inscription_rotation_transposition.encrypt(K3_PT, key);
  assertEq(ct, K3_CT, 'Inscription+Rotation (42x8 CW90, 14x24 CW90) reproduces the real Kryptos K3 ciphertext exactly');
  const pt = CIPHERS.inscription_rotation_transposition.decrypt(K3_CT, key);
  assertEq(pt, K3_PT, 'Inscription+Rotation decrypts the real Kryptos K3 ciphertext back to the real plaintext exactly');

  // keyFromValues round-trip (manual-mode path) reproduces the same key.
  const key2 = CIPHERS.inscription_rotation_transposition.keyFromValues(values);
  assertEq(CIPHERS.inscription_rotation_transposition.encrypt(K3_PT, key2), K3_CT, 'Inscription+Rotation keyFromValues reproduces the working K3 key');
}

// --- Inscription+Rotation: rejects mismatched grid/text sizes and
// mismatched grid products, and round-trips arbitrary rotation combos. ---
{
  let threw = false;
  try {
    CIPHERS.inscription_rotation_transposition.keyFromValues({ rows1: '3', cols1: '4', rotation1: 'CW90', rows2: '5', cols2: '2', rotation2: 'CW90' });
  } catch (e) { threw = true; }
  assertTrue(threw, 'Inscription+Rotation rejects grids whose products (letter counts) differ');

  threw = false;
  try {
    const key = CIPHERS.inscription_rotation_transposition.keyFromValues({ rows1: '3', cols1: '4', rotation1: 'CW90', rows2: '4', cols2: '3', rotation2: 'CCW90' });
    CIPHERS.inscription_rotation_transposition.encrypt('SHORT', key); // 5 letters != 12
  } catch (e) { threw = true; }
  assertTrue(threw, 'Inscription+Rotation rejects plaintext whose length does not match the first grid');

  // Every CW/CCW x 90/180/270 combination round-trips on a 3x4=12 grid.
  const pt = 'ABCDEFGHIJKL';
  for (const rotation1 of ['CW90', 'CW180', 'CW270', 'CCW90', 'CCW180', 'CCW270']) {
    for (const rotation2 of ['CW90', 'CW180', 'CW270', 'CCW90', 'CCW180', 'CCW270']) {
      const key = CIPHERS.inscription_rotation_transposition.keyFromValues({ rows1: '3', cols1: '4', rotation1, rows2: '4', cols2: '3', rotation2 });
      const ct = CIPHERS.inscription_rotation_transposition.encrypt(pt, key);
      assertEq(CIPHERS.inscription_rotation_transposition.decrypt(ct, key), pt, `Inscription+Rotation round-trip (${rotation1}, ${rotation2})`);
    }
  }
}

// --- Hill cipher textbook vector (2x2, "HELP" with key [[3,3],[2,5]]) ---
{
  const key = { size: 2, matrix: [[3, 3], [2, 5]] };
  const ct = CIPHERS.hill.encrypt('HELP', key);
  assertEq(ct, 'HIAT', 'Hill cipher textbook vector (HELP)');
  assertEq(CIPHERS.hill.decrypt(ct, key), 'HELP', 'Hill cipher decrypt round-trip');
}

// --- Enigma known-answer test (rotors I II III, ring AAA, pos AAA, reflector B, no plugboard) ---
{
  const key = { rotors: ['I', 'II', 'III'], ringSettings: [1, 1, 1], initialPositions: ['A', 'A', 'A'], reflector: 'B', plugboard: [] };
  const ct = CIPHERS.enigma.encrypt('AAAAA', key);
  console.log(`Enigma I-II-III AAA/AAA/B no plugboard, input AAAAA -> ${ct}`);
  assertTrue(ct.length === 5 && /^[A-Z]+$/.test(ct), 'Enigma produces 5 letters');
  assertEq(CIPHERS.enigma.decrypt(ct, key), 'AAAAA', 'Enigma self-reciprocal round-trip');
}

// --- Enigma: the "Gillogly" M3 test cipher (a well-known Enigma-cracking test
// vector - German naval-style message, plaintext ends "...der Fuehrer ist
// tot. Der Kampf geht weiter. Doenitz."), cross-checked against a real
// external Enigma solver (the "colossus" project's enigma_solver.c), whose
// reported settings for this exact ciphertext were:
//   M3 | reflector B | rotors II I III | rings AWD | pos BGI |
//   plugs BL EZ IU JO MV PX RW
// colossus's rotor[0] is documented as the LEFTMOST wheel and ring/pos are
// 0-based-as-letters (A=0), matching this tool's "left to right" fields
// exactly except ring settings, which this tool takes as 1-26 (so letter+1).
// This is a genuine external validation - not just internal round-tripping -
// and is what caught a real bug: buildEnigmaMachine() used to treat index 0
// as the *rightmost* rotor while its field label claimed "left to right".
{
  const ct = fs.readFileSync(path.join(__dirname, 'fixtures', 'enigma_gillogly.txt'), 'utf8').trim();
  const expectedPt = fs.readFileSync(path.join(__dirname, 'fixtures', 'enigma_gillogly.solution'), 'utf8').trim();
  const values = {
    rotors: 'II-I-III',
    ringSettings: '1-23-4', // letters A,W,D (0-based) -> 1-based 1,23,4
    initialPositions: 'BGI',
    reflector: 'B',
    plugboard: 'BL EZ IU JO MV PX RW',
  };
  const key = CIPHERS.enigma.keyFromValues(values);
  const pt = CIPHERS.enigma.decrypt(ct, key);
  assertEq(pt, expectedPt, 'Enigma decrypts the Gillogly M3 test cipher to the real German plaintext');
}

// --- Typex: GCHQ's own CyberChef Typex simulator's official "Typex: basic"
// test vector (github.com/gchq/CyberChef, tests/operations/tests/Typex.mjs)
// - the simplest of its three official Typex tests, run with no keyboard
// emulation (CyberChef's other two tests additionally emulate the physical
// keyboard's letter-combination encoding of digits/punctuation/spaces,
// which is why they aren't used here - see the cipher's own comment in
// ciphers.js). No genuine Typex rotor wiring has ever been declassified,
// so - like that CyberChef test itself - this uses one of its documented
// example rotor sets, not real wartime wiring. Input "hello world, this is
// a test message." reduces to letters only ("HELLOWORLDTHISISATESTMESSAGE",
// 29 characters) before being run through the machine. ---
{
  const values = {
    rotors: [
      'MCYLPQUVRXGSAOWNBJEZDTFKHI<BFHNQUW',
      'KHWENRCBISXJQGOFMAPVYZDLTU<BFHNQUW',
      'BYPDZMGIKQCUSATREHOJNLFWXV<BFHNQUW',
      'ZANJCGDLVHIXOBRPMSWQUKFYET<BFHNQUW',
      'QXBGUTOVFCZPJIHSWERYNDAMLK<BFHNQUW',
    ].join('\n'),
    reversed: 'NNNYY',
    ringSettings: '2-4-6-8-10', // letters B,D,F,H,J (1-based)
    initialPositions: 'CEGIK',
    reflector: 'AN BC FG IE KD LU MH OR TS VZ WQ XJ YP',
    plugboard: 'EHZTLCVKFRPQSYANBUIWOJXGMD',
  };
  const key = CIPHERS.typex.keyFromValues(values);
  const pt = onlyLetters('hello world, this is a test message.');
  assertEq(pt, 'HELLOWORLDTHISISATESTMESSAGE', 'Typex test input reduces to the expected 29 letters');
  const ct = CIPHERS.typex.encrypt(pt, key);
  assertEq(ct, 'VIXQQVHLPNUCVLAQDZNZEAYATHWC', 'Typex matches CyberChef\'s official "Typex: basic" reference vector');
  assertEq(CIPHERS.typex.decrypt(ct, key), pt, 'Typex self-reciprocal round-trip on the CyberChef reference vector');
}

// --- Typex: reversing a rotor twice must restore its original wiring
// (physically flipping it back), and cut-and-pasting the same rotor set
// with different reversed-flags must actually change the ciphertext -
// guards against typexReverseWiring()/the reversed-flag plumbing being a
// silent no-op. ---
{
  const CL = global.CipherLib;
  const wiring = 'MCYLPQUVRXGSAOWNBJEZDTFKHI';
  const onceReversed = CL.typexReverseWiring(wiring);
  const twiceReversed = CL.typexReverseWiring(onceReversed);
  assertEq(twiceReversed, wiring, 'Reversing a Typex rotor twice restores its original wiring');
  assertTrue(onceReversed !== wiring, 'Reversing a Typex rotor actually changes its wiring');

  const baseValues = {
    rotors: [
      'MCYLPQUVRXGSAOWNBJEZDTFKHI<BFHNQUW',
      'KHWENRCBISXJQGOFMAPVYZDLTU<BFHNQUW',
      'BYPDZMGIKQCUSATREHOJNLFWXV<BFHNQUW',
      'ZANJCGDLVHIXOBRPMSWQUKFYET<BFHNQUW',
      'QXBGUTOVFCZPJIHSWERYNDAMLK<BFHNQUW',
    ].join('\n'),
    ringSettings: '2-4-6-8-10',
    initialPositions: 'CEGIK',
    reflector: 'AN BC FG IE KD LU MH OR TS VZ WQ XJ YP',
    plugboard: 'EHZTLCVKFRPQSYANBUIWOJXGMD',
  };
  const ctAllForward = CIPHERS.typex.encrypt('HELLOWORLDTHISISATESTMESSAGE', CIPHERS.typex.keyFromValues({ ...baseValues, reversed: 'NNNNN' }));
  const ctAsSpecified = CIPHERS.typex.encrypt('HELLOWORLDTHISISATESTMESSAGE', CIPHERS.typex.keyFromValues({ ...baseValues, reversed: 'NNNYY' }));
  assertTrue(ctAllForward !== ctAsSpecified, 'Typex reversed-rotor flags actually change the ciphertext');
}

// --- Typex: keyFromValues rejects malformed key material. ---
{
  const validRotors = [
    'MCYLPQUVRXGSAOWNBJEZDTFKHI<BFHNQUW',
    'KHWENRCBISXJQGOFMAPVYZDLTU<BFHNQUW',
    'BYPDZMGIKQCUSATREHOJNLFWXV<BFHNQUW',
    'ZANJCGDLVHIXOBRPMSWQUKFYET<BFHNQUW',
    'QXBGUTOVFCZPJIHSWERYNDAMLK<BFHNQUW',
  ].join('\n');
  const validRest = { reversed: 'NNNYY', ringSettings: '2-4-6-8-10', initialPositions: 'CEGIK', reflector: 'AN BC FG IE KD LU MH OR TS VZ WQ XJ YP', plugboard: 'EHZTLCVKFRPQSYANBUIWOJXGMD' };

  function expectThrow(values, label) {
    let threw = false;
    try { CIPHERS.typex.keyFromValues(values); } catch (e) { threw = true; }
    assertTrue(threw, label);
  }
  expectThrow({ rotors: validRotors.split('\n').slice(0, 4).join('\n'), ...validRest }, 'Typex rejects fewer than 5 rotors');
  expectThrow({ rotors: 'ABCDEFGHIJKLMNOPQRSTUVWXY<A\n' + validRotors.split('\n').slice(1).join('\n'), ...validRest }, 'Typex rejects a rotor wiring with a repeated/missing letter');
  expectThrow({ rotors: validRotors, ...validRest, reversed: 'NNNY' }, 'Typex rejects a reversed-flags string that is not exactly 5 characters');
  expectThrow({ rotors: validRotors, ...validRest, ringSettings: '2-4-6-8-27' }, 'Typex rejects a ring setting outside 1-26');
  expectThrow({ rotors: validRotors, ...validRest, initialPositions: 'CEGI' }, 'Typex rejects fewer than 5 initial positions');
  expectThrow({ rotors: validRotors, ...validRest, reflector: 'AA BC FG IE KD LU MH OR TS VZ WQ XJ YP' }, 'Typex rejects a reflector that connects a letter to itself');
  expectThrow({ rotors: validRotors, ...validRest, reflector: 'AN AB FG IE KD LU MH OR TS VZ WQ XJ YP' }, 'Typex rejects a reflector that connects a letter more than once');
  expectThrow({ rotors: validRotors, ...validRest, plugboard: 'AABCDEFGHIJKLMNOPQRSTUVWXY' }, 'Typex rejects a plugboard with a repeated letter');

  // Blank plugboard is valid (defaults to no-op A-Z).
  const key = CIPHERS.typex.keyFromValues({ rotors: validRotors, ...validRest, plugboard: '' });
  assertEq(key.plugboardWiring, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'Typex blank plugboard defaults to the identity substitution');
}

// --- "Looks like Chaocipher" ciphers: hand-worked vectors and validation
// checks for the four new members of that equivalence class (see the
// comment above their registration in ciphers.js). Each is fundamentally
// C = P + K (mod 26) once its own keystream K is produced, so these tests
// focus on verifying K itself is computed correctly - the addition/
// subtraction step is the same one already exercised by Running Key. ---

// --- Transcendental Running Key ---
{
  // pi's decimal expansion starts 3.14159265358979... -> as consecutive
  // digit pairs from offset 0: 31, 41, 59, 26, 53 -> mod 26: 5, 15, 7, 0, 1
  // -> F, P, H, A, B. Hand-computable directly from the well-known digits.
  const key = CIPHERS.transcendental_running_key.keyFromValues({ constant: 'pi', offset: '0' });
  assertEq(CIPHERS.transcendental_running_key.encrypt('A', key), 'F', 'Transcendental Running Key (pi, offset 0): hand-verified first letter');
  assertEq(CIPHERS.transcendental_running_key.encrypt('AAAAA', key), 'FPHAB', 'Transcendental Running Key (pi, offset 0): hand-verified 5-letter keystream');
  assertEq(CIPHERS.transcendental_running_key.decrypt('FPHAB', key), 'AAAAA', 'Transcendental Running Key (pi) decrypt round-trip');

  // e's decimal expansion starts 2.71828182845... -> pairs 27,18,28,18,28
  // -> mod 26: 1, 18, 2, 18, 2 -> B, S, C, S, C.
  const keyE = CIPHERS.transcendental_running_key.keyFromValues({ constant: 'e', offset: '0' });
  assertEq(CIPHERS.transcendental_running_key.encrypt('AAAAA', keyE), 'BSCSC', 'Transcendental Running Key (e, offset 0): hand-verified 5-letter keystream');

  let threw = false;
  try { CIPHERS.transcendental_running_key.keyFromValues({ constant: 'phi', offset: '0' }); } catch (err) { threw = true; }
  assertTrue(threw, 'Transcendental Running Key rejects an unsupported constant');

  threw = false;
  try {
    const nearEnd = CIPHERS.transcendental_running_key.keyFromValues({ constant: 'pi', offset: '9990' });
    CIPHERS.transcendental_running_key.encrypt('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', nearEnd); // needs 60 more digits than remain
  } catch (err) { threw = true; }
  assertTrue(threw, 'Transcendental Running Key rejects a request that runs past the precomputed digits');

  assertTrue(global.CIPHERGEN_TRANSCENDENTAL_DIGITS.pi.length >= 5000 && global.CIPHERGEN_TRANSCENDENTAL_DIGITS.e.length >= 5000, 'At least 5000 digits of pi and e are precomputed');
}

// --- Linear Congruential Keystream ---
{
  // X0=7, a=3, c=5, m=100: X1=(21+5)%100=26 -> mod26=0 -> A
  //                         X2=(78+5)%100=83 -> mod26=5 -> F
  //                         X3=(249+5)%100=54 -> mod26=2 -> C
  const key = { multiplier: 3, increment: 5, modulus: 100, seed: 7 };
  assertEq(CIPHERS.lcg_keystream.encrypt('AAA', key), 'AFC', 'Linear Congruential Keystream: hand-worked vector (a=3,c=5,m=100,seed=7)');
  assertEq(CIPHERS.lcg_keystream.decrypt('AFC', key), 'AAA', 'Linear Congruential Keystream decrypt round-trip');

  // randomKey() must always satisfy the Hull-Dobell theorem for its chosen
  // power-of-10 modulus (a ≡ 1 mod 20; c coprime to 10) - i.e. full period,
  // every time, not just "usually".
  for (let i = 0; i < 30; i++) {
    const rk = CIPHERS.lcg_keystream.randomKey().key;
    assertTrue([10000, 100000, 1000000].includes(rk.modulus), `LCG randomKey ${i}: modulus is one of the supported power-of-10 values`);
    assertEq((rk.multiplier - 1) % 20, 0, `LCG randomKey ${i}: multiplier satisfies Hull-Dobell (a ≡ 1 mod 20)`);
    assertTrue(rk.increment % 2 !== 0 && rk.increment % 5 !== 0, `LCG randomKey ${i}: increment is coprime to 10 (Hull-Dobell)`);
  }

  const badParams = [
    [{ multiplier: '3', increment: '5', modulus: '10', seed: '1' }, 'a modulus below 26'],
    [{ multiplier: '3', increment: '5', modulus: '100', seed: '100' }, 'a seed equal to the modulus'],
    [{ multiplier: '0', increment: '5', modulus: '100', seed: '1' }, 'a non-positive multiplier'],
  ];
  badParams.forEach(([values, label]) => {
    let bad = false;
    try { CIPHERS.lcg_keystream.keyFromValues(values); } catch (err) { bad = true; }
    assertTrue(bad, `Linear Congruential Keystream rejects ${label}`);
  });
}

// --- Lagged Fibonacci Autokey ---
{
  // lags (1,2) [ordinary Fibonacci recurrence], primer "AB" (positions -2,-1).
  // stream=[A,B]; i=0: k=stream[1]+stream[0]=B+A=1+0=1, P=C(2) -> C=D(3), push C.
  //          i=1: k=stream[2]+stream[1]=C+B=2+1=3, P=A(0) -> C=D(3), push A.
  //          i=2: k=stream[3]+stream[2]=A+C=0+2=2, P=T(19) -> C=V(21).
  const key = { lag1: 1, lag2: 2, primer: 'AB' };
  assertEq(CIPHERS.lagged_fibonacci_autokey.encrypt('CAT', key), 'DDV', 'Lagged Fibonacci Autokey hand-worked vector (lags 1,2, primer AB)');
  assertEq(CIPHERS.lagged_fibonacci_autokey.decrypt('DDV', key), 'CAT', 'Lagged Fibonacci Autokey decrypt round-trip');

  const fibonacciLagPairs = [[1, 2], [2, 3], [3, 5], [5, 8], [8, 13]];
  for (let i = 0; i < 20; i++) {
    const rk = CIPHERS.lagged_fibonacci_autokey.randomKey().key;
    assertTrue(fibonacciLagPairs.some(([a, b]) => a === rk.lag1 && b === rk.lag2), `Lagged Fibonacci randomKey ${i}: lag pair is one of the offered Fibonacci pairs`);
    assertEq(rk.primer.length, Math.max(rk.lag1, rk.lag2), `Lagged Fibonacci randomKey ${i}: primer length matches max(lag1,lag2)`);
  }

  const badParams = [
    [{ lags: '3,3', primer: 'ABC' }, 'equal lag values'],
    [{ lags: '3,5', primer: 'ABC' }, 'a primer shorter than max(lag1,lag2)'],
    [{ lags: '3,5', primer: 'ABCDEF' }, 'a primer longer than max(lag1,lag2)'],
    [{ lags: '0,5', primer: 'ABCDE' }, 'a non-positive lag'],
  ];
  badParams.forEach(([values, label]) => {
    let bad = false;
    try { CIPHERS.lagged_fibonacci_autokey.keyFromValues(values); } catch (err) { bad = true; }
    assertTrue(bad, `Lagged Fibonacci Autokey rejects ${label}`);
  });
}

// --- Cellular Automaton Running Key (Rule 30) ---
{
  // Independently re-derive Rule 30's canonical 8-row truth table (new
  // center = left XOR (center OR right)) directly against rule30Step, using
  // a length-3 cyclic row so [row[0],row[1],row[2]] = [left,center,right]
  // unambiguously for the middle index.
  const CL = global.CipherLib;
  const RULE30_TRUTH = { '111': 0, '110': 0, '101': 0, '100': 1, '011': 1, '010': 1, '001': 1, '000': 0 };
  Object.entries(RULE30_TRUTH).forEach(([pattern, expected]) => {
    const row = pattern.split('').map(Number);
    const next = CL.rule30Step(row);
    assertEq(next[1], expected, `Rule 30 truth table: neighborhood ${pattern} -> ${expected}`);
  });

  const key = { keyword: 'WOLFRAM', startGeneration: 0 };
  const ct = CIPHERS.rule30_running_key.encrypt('THEQUICKBROWNFOX', key);
  assertEq(ct, 'YKJFOCSNFFTBBHQA', 'Cellular Automaton Running Key (Rule 30) vector (keyword WOLFRAM, start 0)');
  assertEq(CIPHERS.rule30_running_key.decrypt(ct, key), 'THEQUICKBROWNFOX', 'Cellular Automaton Running Key decrypt round-trip');

  const ctDifferentKeyword = CIPHERS.rule30_running_key.encrypt('THEQUICKBROWNFOX', { keyword: 'TURING', startGeneration: 0 });
  assertTrue(ctDifferentKeyword !== ct, 'Cellular Automaton Running Key: changing the keyword changes the keystream');
  const ctDifferentStart = CIPHERS.rule30_running_key.encrypt('THEQUICKBROWNFOX', { keyword: 'WOLFRAM', startGeneration: 50 });
  assertTrue(ctDifferentStart !== ct, 'Cellular Automaton Running Key: changing the warm-up generation count changes the keystream');

  let threw = false;
  try { CIPHERS.rule30_running_key.keyFromValues({ keyword: 'WOLFRAM', startGeneration: '-1' }); } catch (err) { threw = true; }
  assertTrue(threw, 'Cellular Automaton Running Key rejects a negative warm-up generation count');
}

// --- ADFGX / ADFGVX / Bifid / Trifid / Myszkowski / Porta / Autokey / Running key / Scytale / Double columnar / Homophonic / Simple substitution round-trip already covered above generically ---

// ---------------------------------------------------------------------
// Solitaire / Chaocipher variant family (js/ciphers_variants.js). Most of
// these are new designs with no external reference, so - as for the four
// Chaocipher variants above - they're tied back to ciphers that are
// verified: the generic machines with every option at its default must be
// Solitaire / Chaocipher / Double Splice exactly, and every key that makes
// a variant collapse onto a verified cipher must reproduce it exactly.
// LC4 has a real published vector.
// ---------------------------------------------------------------------
function letterNumT(ch) { return ch.charCodeAt(0) - 65; }
function numLetterT(n) { return String.fromCharCode(65 + (((n % 26) + 26) % 26)); }
{
  const CL = global.CipherLib;
  const { solMachine, chaoMachine } = CL.variantMachines;
  const G = global.CipherGenerator;
  const variantIds = Object.keys(CIPHERS).filter((id) => CIPHERS[id].group);
  assertEq(variantIds.length, 44, 'variant family: 44 cipher types registered');
  const PT = 'BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSION';
  const realPts = [PT];
  for (let r = 0; r < 12; r++) realPts.push(G.pickPlaintextSequence(CL.randInt(60, 300)).words.join(''));
  const chaoKey = () => { const k = CIPHERS.chaocipher.randomKey().key; return { left: k.leftAlphabet, right: k.rightAlphabet, gen: k }; };

  // --- LC4: the encryption example in Kaminsky's paper (Appendix A): key,
  // nonce "solwbf", message "im_about_to_put_the_hammer_down" followed by
  // the signature "#rubberduck" (no header). ---
  {
    const key = CIPHERS.lc4_elsiefour.keyFromValues({ state: 'xv7ydq#opaj_39rzut8b45wcsgehmiknf26l', nonce: 'solwbf' });
    const msg = CIPHERS.lc4_elsiefour.normalizeText('im_about_to_put_the_hammer_down#rubberduck');
    const ct = CIPHERS.lc4_elsiefour.encrypt(msg, key);
    assertEq(ct, 'I2ZQPILR2YQGPTLTRZX2_9FZLMBO3Y8_9PYSSX8NF2', 'LC4: Kaminsky\'s published encryption example');
    assertEq(CIPHERS.lc4_elsiefour.decrypt(ct, key), msg, 'LC4: decrypts the published example');
    let threw = false;
    try { CIPHERS.lc4_elsiefour.keyFromValues({ state: 'xv7ydq#opaj_39rzut8b45wcsgehmiknf26', nonce: '' }); } catch (e) { threw = true; }
    assertTrue(threw, 'LC4: rejects a 35-symbol state');
  }

  // --- generic machines at their defaults = the verified ciphers ---
  {
    const sol = solMachine({});
    const solEncrypt = (pt, pass) => {
      const deck = sol.keyDeck(pass);
      return pt.split('').map((ch) => numLetterT(letterNumT(ch) + sol.next(deck, null))).join('');
    };
    let bad = 0;
    for (const pt of realPts) {
      const pass = CIPHERS.solitaire.randomKey().key.passphrase;
      if (solEncrypt(pt, pass) !== CIPHERS.solitaire.encrypt(pt, { passphrase: pass })) bad++;
    }
    assertEq(bad, 0, 'solMachine({}) = Solitaire (Pontifex) on every test message');
    assertEq(solEncrypt('SOLITAIREX', 'CRYPTONOMICON'), 'KIRAKSFJAN', 'solMachine({}) reproduces Schneier\'s Sample 3');

    let badChao = 0, badDouble = 0;
    for (const pt of realPts) {
      const k = chaoKey();
      if (chaoMachine({}).run(pt, k, false) !== CIPHERS.chaocipher.encrypt(pt, k.gen)) badChao++;
      if (chaoMachine({ reps: () => 2 }).run(pt, k, false) !== CIPHERS.chaocipher_double_splice.encrypt(pt, k.gen)) badDouble++;
    }
    assertEq(badChao, 0, 'chaoMachine({}) = Chaocipher on every test message');
    assertEq(badDouble, 0, 'chaoMachine({reps: 2}) = Chaocipher: Double Splice on every test message');
  }

  // --- keys that collapse a variant onto a verified cipher ---
  {
    const same = (label, fn) => {
      let bad = 0;
      for (const pt of realPts) if (!fn(pt)) bad++;
      assertEq(bad, 0, label);
    };
    const E = (id, pt, key) => CIPHERS[id].encrypt(pt, key);
    same('Keyed Splice Count 1 = Chaocipher', (pt) => { const k = chaoKey(); return E('chaocipher_keyed_splices', pt, { left: k.left, right: k.right, splices: [1] }) === E('chaocipher', pt, k.gen); });
    same('Keyed Splice Count 2 = Double Splice', (pt) => { const k = chaoKey(); return E('chaocipher_keyed_splices', pt, { left: k.left, right: k.right, splices: [2] }) === E('chaocipher_double_splice', pt, k.gen); });
    same('Keyed Splice Count 3 = Triple Splice', (pt) => { const k = chaoKey(); return E('chaocipher_keyed_splices', pt, { left: k.left, right: k.right, splices: [3] }) === E('chaocipher_triple_splice', pt, k); });
    same('Keyed Splice Count 1-2 = Alternating Single/Double', (pt) => { const k = chaoKey(); return E('chaocipher_keyed_splices', pt, { left: k.left, right: k.right, splices: [1, 2] }) === E('chaocipher_alternating_splice', pt, k); });
    same('Double Splice, Moved Cut with cut 13 = Double Splice', (pt) => { const k = chaoKey(); return E('chaocipher_double_splice_cut', pt, { left: k.left, right: k.right, cut: 13 }) === E('chaocipher_double_splice', pt, k.gen); });
    same('Offset Reading Window with offset 0 = Chaocipher', (pt) => { const k = chaoKey(); return E('chaocipher_reading_offset', pt, { left: k.left, right: k.right, read: 0 }) === E('chaocipher', pt, k.gen); });
    same('Keyed Rotation with keyword A = Chaocipher', (pt) => { const k = chaoKey(); return E('chaocipher_keyed_rotation', pt, { left: k.left, right: k.right, rot: [0], rotWord: 'A' }) === E('chaocipher', pt, k.gen); });
    same('Periodic Reset longer than the message = Chaocipher', (pt) => { const k = chaoKey(); return E('chaocipher_periodic_reset', pt, { left: k.left, right: k.right, period: 1000 }) === E('chaocipher', pt, k.gen); });
    same('Vigenere Then Double Splice with keyword A = Double Splice', (pt) => { const k = chaoKey(); return E('chaocipher_vigenere_pre', pt, { left: k.left, right: k.right, keyword: 'A' }) === E('chaocipher_double_splice', pt, k.gen); });
    same('Double Splice Then Vigenere with keyword A = Double Splice', (pt) => { const k = chaoKey(); return E('chaocipher_vigenere_post', pt, { left: k.left, right: k.right, keyword: 'A' }) === E('chaocipher_double_splice', pt, k.gen); });
    same('Vigenere Then Double Splice = Double Splice(Vigenere(P))', (pt) => { const k = chaoKey(); return E('chaocipher_vigenere_pre', pt, { left: k.left, right: k.right, keyword: 'KRYPTOS' }) === E('chaocipher_double_splice', E('vigenere', pt, { keyword: 'KRYPTOS' }), k.gen); });
    same('Double Splice Then Vigenere = Vigenere(Double Splice(P))', (pt) => { const k = chaoKey(); return E('chaocipher_vigenere_post', pt, { left: k.left, right: k.right, keyword: 'KRYPTOS' }) === E('vigenere', E('chaocipher_double_splice', pt, k.gen), { keyword: 'KRYPTOS' }); });
    same('Double Splice Plus Position = Double Splice shifted by position', (pt) => {
      const k = chaoKey();
      const ds = E('chaocipher_double_splice', pt, k.gen).split('').map((ch, t) => numLetterT(letterNumT(ch) + t)).join('');
      return E('chaocipher_progressive_post', pt, { left: k.left, right: k.right }) === ds;
    });
    same('Two Machines in Series = Chaocipher(Chaocipher(P, key 1), key 2)', (pt) => {
      const a = chaoKey(), b = chaoKey();
      return E('chaocipher_cascade', pt, { k1: { left: a.left, right: a.right }, k2: { left: b.left, right: b.right } }) === E('chaocipher', E('chaocipher', pt, a.gen), b.gen);
    });
    same('Mirdek: No IV = Mirdek with the passphrase\'s keyed alphabet as IV, IV dropped', (pt) => {
      const pass = CIPHERS.mirdek.randomKey().key.passphrase;
      const iv = CL.keyedAlphabet26(pass).slice(0, 25);
      return E('mirdek_no_iv', pt, { passphrase: pass }) === E('mirdek', pt, { iv, passphrase: pass }).slice(25);
    });
    same('Solitaire: Subtractive Combination = Solitaire decryption', (pt) => { const p = CIPHERS.solitaire.randomKey().key.passphrase; return E('solitaire_variant_beaufort', pt, { passphrase: p }) === CIPHERS.solitaire.decrypt(pt, { passphrase: p }); });
    same('Solitaire: Beaufort Combination is self-reciprocal', (pt) => { const k = { passphrase: CIPHERS.solitaire.randomKey().key.passphrase }; return E('solitaire_beaufort', E('solitaire_beaufort', pt, k), k) === pt; });
    same('Solitaire: Beaufort Combination = −(P − K)', (pt) => {
      const k = { passphrase: CIPHERS.solitaire.randomKey().key.passphrase };
      const neg = E('solitaire_variant_beaufort', pt, k).split('').map((ch) => numLetterT(-letterNumT(ch))).join('');
      return E('solitaire_beaufort', pt, k) === neg;
    });
  }

  // --- hand-worked vectors ---
  {
    // Enigma rotor I's wiring, start 0, on AAA: s=0: W[A]=E -> E; s=1: W[B]=K
    // (10) - 1 = J; s=2: W[C]=M (12) - 2 = K.
    const rotorKey = { wiring: 'EKMFLGDQVZNTOWYHXUSPAIBRCJ', start: 0 };
    assertEq(CIPHERS.single_rotor.encrypt('AAA', rotorKey), 'EJK', 'Single Stepping Rotor: hand-worked vector (rotor I wiring, AAA -> EJK)');
    assertEq(CIPHERS.single_rotor.decrypt('EJK', rotorKey), 'AAA', 'Single Stepping Rotor: decrypts the hand-worked vector');
    // Straight outer ring and disk, steps 2,5 from offset 3: offsets 3, 5, 10, 12.
    const kryKey = { outer: CL.ALPHABET, inner: CL.ALPHABET, steps: [2, 5], start: 3 };
    assertEq(CIPHERS.kryha.encrypt('AAAA', kryKey), 'DFKM', 'Kryha Stepping Disk: hand-worked vector (offsets 3, 5, 10, 12)');
    // OFB with plaintext all A: the ciphertext is the keystream, and each
    // keystream letter is the machine's encipherment of the previous one.
    const k = { left: 'XLEMFHIWOVNYRUDQCJPASGBTKZ', right: 'SGLBIZHJMFTRXAVKNQPDWYCUOE', seed: 'K' };
    const ks = CIPHERS.chaocipher_ofb_keystream.encrypt('AAAAAAAAAA', k);
    const m = chaoMachine({ reps: () => 2 }).start(k, null);
    let x = 'K', expect = '';
    for (let t = 0; t < 10; t++) { x = m.step(x, false); expect += x; }
    assertEq(ks, expect, 'Output-Feedback Keystream: keystream = Double Splice run on its own output');
    // Spritz's w must be coprime to 26.
    for (const w of ['13', '2', '0', '26']) {
      let threw = false;
      try { CIPHERS.spritz_26.keyFromValues({ passphrase: 'KEY', w }); } catch (e) { threw = true; }
      assertTrue(threw, `Spritz on 26 Letters rejects w=${w}`);
    }
  }

  // --- Vigenere Then Double Splice with a start letter: the partial keys
  // ("at_letter": t0) the kryptos-classifier known-plaintext attack reports,
  // whose disks are the machine's state just before letter t0. ---
  {
    const def = CIPHERS.chaocipher_vigenere_pre;
    let bad = 0;
    for (const pt of realPts) {
      const { key } = def.randomKey({ ptLength: pt.length });
      const ct = def.encrypt(pt, key);
      const t0 = CL.randInt(1, pt.length - 1);
      // The disks this key's machine has just before letter t0 ...
      const st = def.trace(pt, key).machines[0].steps[t0];
      const k0 = { left: st.left.join(''), right: st.right.join(''), keyword: key.keyword, at_letter: t0 };
      // ... started at t0 must give letters t0.. of the full run (which
      // also checks the keyword stays in step with the absolute position).
      const q = '?'.repeat(t0);
      if (def.encrypt(pt, k0) !== q + ct.slice(t0) || def.decrypt(ct, k0) !== q + pt.slice(t0)) bad++;
      const tr = def.trace(pt, k0);
      if (tr.steps.length !== pt.length || tr.machines[0].steps.length !== pt.length || tr.steps.map((s) => s.ctChar).join('') !== q + ct.slice(t0)) bad++;
    }
    assertEq(bad, 0, 'Vigenere Then Double Splice: start letter t0 with the machine\'s disks at t0 = letters t0.. of the full run');

    // A fixed key with a start letter (Byrne's published example alphabets).
    const base = { leftAlphabet: 'HXUCZVAMDSLKPEFJRIGTWOBNYQ', rightAlphabet: 'PTLNBQDEOYSFAVZKGJRIHWXUMC', keyword: 'KRYPTOS' };
    const skey = def.keyFromValues(Object.assign({}, base, { atLetter: '35' }));
    assertEq(def.keyInfo(skey), 'left=HXUCZVAMDSLKPEFJRIGTWOBNYQ right=PTLNBQDEOYSFAVZKGJRIHWXUMC keyword=KRYPTOS at_letter=35', 'Vigenere Then Double Splice: key line shows the start letter');
    // The cross-check against the attack suite's Python engine uses a vector
    // that is kept out of version control: it is read from the git-ignored
    // k4-range-attack folder and runs only where that file exists.
    const localVec = path.join(__dirname, '..', '..', '..', 'k4-range-attack', 'local-test-vectors', 'cipher_generator_k4.json');
    if (fs.existsSync(localVec)) {
      const v = JSON.parse(fs.readFileSync(localVec, 'utf8'));
      const vkey = CIPHERS[v.cipher].keyFromValues(v.values);
      assertEq(CIPHERS[v.cipher].decrypt(v.ciphertext, vkey), '?'.repeat(v.unknownPrefix) + v.expectAfterPrefix,
        'Vigenere Then Double Splice: local start-letter vector matches the Python attack engine');
      assertEq(CIPHERS[v.cipher].keyInfo(vkey), v.keyInfo, 'Vigenere Then Double Splice: local vector key line');
    }
    // Blank or 0 = no start letter (random keys and their CSV rows unchanged).
    assertEq(JSON.stringify(def.keyFromValues(Object.assign({}, base, { atLetter: '' }))), JSON.stringify(def.keyFromValues(base)), 'Vigenere Then Double Splice: blank start letter = none');
    assertEq(def.keyFromValues(Object.assign({}, base, { atLetter: '0' })).at_letter, undefined, 'Vigenere Then Double Splice: start letter 0 = none');
    for (const badVal of ['-1', '3.5', 'x']) {
      let threw = false;
      try { def.keyFromValues(Object.assign({}, base, { atLetter: badVal })); } catch (e) { threw = true; }
      assertTrue(threw, `Vigenere Then Double Splice: rejects start letter ${badVal}`);
    }
    let threw = false;
    try { def.decrypt('ABCDE', Object.assign({}, skey, { at_letter: 5 })); } catch (e) { threw = true; }
    assertTrue(threw, 'Vigenere Then Double Splice: rejects a start letter past the end of the message');
  }

  // --- every variant: trace() = encrypt(), samples parse, key checks ---
  for (const id of variantIds) {
    const def = CIPHERS[id];
    let bad = 0;
    for (const pt of realPts.slice(0, 6)) {
      const { key } = def.randomKey({ ptLength: pt.length });
      const tr = def.trace(pt, key);
      const fromTrace = tr.steps.map((s) => s.ctChar).join('');
      if (fromTrace !== def.encrypt(pt, key) || tr.steps.length !== pt.length) bad++;
    }
    assertEq(bad, 0, `${id}: trace() agrees with encrypt() letter for letter`);
    assertTrue(typeof def.hint === 'string' && def.hint.length > 40, `${id}: has a manual-mode hint`);
    assertTrue(def.sample && def.sample.values, `${id}: has a visualizer sample`);
    try {
      const key = def.keyFromValues(def.sample.values);
      const pt = (def.normalizeText || onlyLetters)(def.sample.pt || PT);
      assertEq(def.decrypt(def.encrypt(pt, key), key), pt, `${id}: sample key round-trips`);
    } catch (e) { failures++; checks++; console.log(`FAIL: ${id} sample key: ${e.message}`); }
    // keyInfo keeps the model-13 data's format (its first field).
    const info = def.keyInfo(def.randomKey().key);
    assertTrue(/^(passphrase|left|left1|state|outer|wiring)=/.test(info), `${id}: keyInfo format (${info.slice(0, 30)}...)`);
  }
  {
    // A few rejections of malformed manual keys.
    const rejects = [
      ['chaocipher_triple_splice', { leftAlphabet: 'ABC', rightAlphabet: CL.ALPHABET }],
      ['chaocipher_keyed_splices', { leftAlphabet: CL.ALPHABET, rightAlphabet: CL.ALPHABET, splices: '1-0-2' }],
      ['chaocipher_periodic_reset', { leftAlphabet: CL.ALPHABET, rightAlphabet: CL.ALPHABET, period: '0' }],
      ['chaocipher_double_splice_cut', { leftAlphabet: CL.ALPHABET, rightAlphabet: CL.ALPHABET, cutPosition: '25' }],
      ['chaocipher_ofb_keystream', { leftAlphabet: CL.ALPHABET, rightAlphabet: CL.ALPHABET, seed: 'AB' }],
      ['solitaire_half_deck', { passphrase: '123' }],
      ['kryha', { outer: CL.ALPHABET, inner: CL.ALPHABET, steps: '3-x-1', start: '0' }],
      ['single_rotor', { wiring: CL.ALPHABET, start: '26' }],
    ];
    for (const [id, values] of rejects) {
      let threw = false;
      try { CIPHERS[id].keyFromValues(values); } catch (e) { threw = true; }
      assertTrue(threw, `${id}: rejects a malformed key ${JSON.stringify(values)}`);
    }
  }

  // --- the generator, end to end, over every variant (as Bulk Generate
  // runs it, with the length range the classifier data used) ---
  asyncTest((done) => {
    G.generateBulkAsync({
      cipherIds: variantIds,
      lengthSpec: { min: 60, max: 408 },
      quantity: 4,
      isCancelled: () => false,
      onCipherDone: (cipherId, results, skipped) => {
        assertEq(results.length, 4, `generateBulkAsync: ${cipherId} produced 4 rows`);
        assertEq(skipped, 0, `generateBulkAsync: ${cipherId} skipped none`);
        results.forEach((r) => {
          assertTrue(r.ciphertext.length >= 60 && r.ciphertext.length <= 408 && r.ciphertext.length === r.plaintextNoSpaces.length,
            `generateBulkAsync: ${cipherId} ciphertext length ${r.ciphertext.length} in [60, 408] and equal to the plaintext's`);
          assertEq(r.cipherLabel, CIPHERS[cipherId].label, `generateBulkAsync: ${cipherId} row label`);
        });
      },
      onAllDone: (byType) => {
        assertEq(byType.length, variantIds.length, 'generateBulkAsync: every variant type ran');
        const csv = G.resultsToCsv(byType.reduce((acc, t) => acc.concat(t.results), []));
        assertEq(csv.split('\r\n').length, 1 + 4 * variantIds.length, 'resultsToCsv: one header plus one line per variant row');
        done();
      },
      onError: (e, id) => { failures++; checks++; console.log(`FAIL: generateBulkAsync ${id}: ${e.message}`); },
    });
  });
}

runAsyncTests(asyncTests, () => {
  console.log(`\n=== TOTAL: ${checks} checks, ${failures} failures ===`);
  process.exit(failures ? 1 : 0);
});
