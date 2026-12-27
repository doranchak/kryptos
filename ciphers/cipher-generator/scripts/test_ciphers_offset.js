// Node self-test for js/ciphers_offset.js (position-offset polyalphabetic ciphers): round trips,
// form values, reference vectors, the placement identities the file relies on, and the bulk generator.
//   node scripts/test_ciphers_offset.js
'use strict';
const fs = require('fs');
const path = require('path');
global.window = global;
function load(relPath) { (0, eval)(fs.readFileSync(path.join(__dirname, '..', relPath), 'utf8')); }
load('js/data/dictionary_data.js');
load('js/data/corpora_data.js');
load('js/data/transcendental_digits.js');
load('js/ciphers.js');
load('js/ciphers_variants.js');
load('js/ciphers_k4like.js');
load('js/ciphers_offset.js');
load('js/generator.js');
const L = global.CipherLib, G = global.CipherGenerator, PO = L.positionOffset, C = L.CIPHERS;
let checks = 0, failures = 0;
const ok = (c, msg) => { checks++; if (!c) { failures++; if (failures < 40) console.log('FAIL: ' + msg); } };
const randText = (n) => { let s = ''; for (let i = 0; i < n; i++) s += L.ALPHABET[L.randInt(0, 25)]; return s; };
const sub = (a, b) => a.split('').map((ch, i) => L.numLetter(L.letterNum(ch) - L.letterNum(b[i]))).join('');
const IDS = ['poff_vigenere', 'poff_beaufort', 'poff_porta', 'poff_autokey', 'poff_quagmire1', 'poff_quagmire1_pt',
  'poff_quagmire2', 'poff_quagmire2_key', 'poff_quagmire3', 'poff_quagmire3_pt', 'poff_quagmire3_key',
  'poff_quagmire4', 'poff_quagmire4_pt', 'poff_quagmire4_key'];
ok(PO.SCHEMES.length === 14, 'registered position-offset types: ' + PO.SCHEMES.length);
for (const id of IDS) ok(!!C[id] && /^Position Offset: /.test(C[id].label), id + ' is registered and labelled');

// round trips, form values, key info, for random and themed keys
const LENS = [1, 2, 5, 12, 13, 60, 96, 97, 98, 200, 408];
for (const s of PO.SCHEMES) {
  for (const theme of [false, true]) {
    for (let rep = 0; rep < 33; rep++) {
      const n = LENS[rep % LENS.length];
      const pt = rep % 3 === 0 ? randText(n) : (G.pickPlaintextSequence(n) || { words: [randText(n)] }).words.join('');
      try {
        const { key, values } = s.randomKey({ ptLength: n, theme });
        const ct = s.encrypt(pt, key);
        ok(ct.length === n && /^[A-Z]*$/.test(ct), s.id + ' n=' + n + ': ciphertext is letters of the same length');
        ok(s.decrypt(ct, key) === pt, s.id + ' n=' + n + ': round trip (' + s.keyInfo(key) + ')');
        ok(s.encrypt(pt, s.keyFromValues(values)) === ct, s.id + ' n=' + n + ': form values rebuild the key (' + s.keyInfo(key) + ')');
        ok(/ offset=[+-]\d+([+-]\d+)* origin=-?\d+$/.test(s.keyInfo(key)), s.id + ': key info ' + s.keyInfo(key));
        const t = key.offset.terms;
        ok(t.length >= 1 && t.length <= 3 && t.every((x) => x.modulus >= 2 && x.modulus <= 20 && Math.abs(x.coef) === 1), s.id + ': random offset terms');
        ok(new Set(t.map((x) => x.modulus)).size === t.length, s.id + ': distinct random moduli');
      } catch (e) { ok(false, s.id + ' n=' + n + ': threw ' + e.message); }
    }
  }
  ok(s.fields.length >= 3 && typeof s.hint === 'string' && s.hint.length > 0, s.id + ': descriptor');
}

// the offset: parsing, text, values
{
  const T = (s) => PO.offsetText({ terms: PO.parseOffset(s) });
  ok(T('+5-12') === '+5-12', 'parse +5-12');
  ok(T('i mod 5 - i mod 12') === '+5-12', 'parse "i mod 5 - i mod 12"');
  ok(T('+(n%5)-(n%12)') === '+5-12', 'parse +(n%5)-(n%12)');
  ok(T('5,-12') === '+5-12', 'parse 5,-12');
  ok(T('-2*7+3') === '-2*7+3', 'parse a coefficient');
  for (const bad of ['', '+1', '+26*5', 'x5', '5+']) {
    let threw = false;
    try { PO.parseOffset(bad); } catch (e) { threw = true; }
    ok(threw, 'rejects offset "' + bad + '"');
  }
  const O = PO.offsets(13, { terms: PO.parseOffset('+5-12'), origin: 1 });
  // n = 1..13: (n mod 5) - (n mod 12) = 1-1 2-2 3-3 4-4 0-5 1-6 2-7 3-8 4-9 0-10 1-11 2-0 3-1
  ok(O.join(',') === [0, 0, 0, 0, 21, 21, 21, 21, 21, 16, 16, 2, 2].join(','), 'offset values, origin 1: ' + O.join(','));
  const O0 = PO.offsets(3, { terms: PO.parseOffset('+2*7'), origin: 0 });
  ok(O0.join(',') === '0,2,4', 'offset values with a coefficient, origin 0');
}

// reference vector: the user's example (Quagmire II tableau, keyword GIRASOL, offset on the ciphertext letter)
const EX_PT = 'CIAMARKERONTHEGROUNDEASTNORTHEASTOFKRYPTOSDECODEUSINGSETTHEORYBERLINCLOCKANDFOLLOWMARKERDIRECTION';
const EX_CT = 'ZCOCCFZYEWUVJINHHWAEAYPQYEOXZHRKSYECQBGKBMYCBWRGQQMHDIGGMAZGKYLGVXXLTNVTOYWDLQYPXOHAZARVYOEMVGJGK';
{
  const s = C.poff_quagmire2;
  const key = s.keyFromValues({ keyword: 'GIRASOL', indicator: 'XGOWH', offset: 'i mod 5 - i mod 12', origin: '1' });
  ok(s.encrypt(EX_PT, key) === EX_CT, 'reference vector: Quagmire II GIRASOL/XGOWH, offset +5-12, origin 1');
  ok(s.decrypt(EX_CT, key) === EX_PT, 'reference vector decrypts');
  // the same cipher read the other way: a Quagmire I tableau applied to the ciphertext once the offset is removed
  const O = PO.offsets(EX_CT.length, key.offset).map((v) => L.numLetter(v)).join('');
  const q1 = C.quagmire1;
  // Q1 encrypt with keyword GIRASOL: Minv[x] + k - anchor; here PT = Minv[CT - O] - Minv[k_j], so the Q1 indicator is anchor - Minv[k_j]
  const M = L.keyedAlphabet26('GIRASOL'), Minv = {}; for (let i = 0; i < 26; i++) Minv[M[i]] = i;
  const q1ind = 'XGOWH'.split('').map((k) => L.numLetter(Minv.A - Minv[k])).join('');
  ok(q1.encrypt(sub(EX_CT, O), { keyword1: 'GIRASOL', indicator: q1ind }) === EX_PT, 'PT = Quagmire I(CT - offset): the example read in the decrypt direction');
  ok(C.quagmire2.encrypt(EX_PT, { keyword1: 'GIRASOL', indicator: 'XGOWH' }) === sub(EX_CT, O), 'offset removed, the example is plain Quagmire II');
}

// hand-worked vectors
{
  // Vigenere key B, offset +3 origin 0: O = 0 1 2 0 1 2; AAAAAA -> B C D B C D
  ok(C.poff_vigenere.encrypt('AAAAAA', C.poff_vigenere.keyFromValues({ keyword: 'B', offset: '+3', origin: '0' })) === 'BCDBCD', 'Vigenere vector');
  // Beaufort key Z, offset -2 origin 1: O = -1 0 -1 0; C = 25 - P + O: A..D -> Y Y W W
  ok(C.poff_beaufort.encrypt('ABCD', C.poff_beaufort.keyFromValues({ keyword: 'Z', offset: '-2', origin: '1' })) === 'YYWW', 'Beaufort vector');
  // Autokey primer A, offset +2 origin 1: O = 1 0 1; key A, B, C (plaintext); BCD -> B+A+1=C, C+B+0=D, D+C+1=G
  ok(C.poff_autokey.encrypt('BCD', C.poff_autokey.keyFromValues({ primer: 'A', offset: '+2', origin: '1' })) === 'CDG', 'Autokey vector');
  // Porta key A (group 0), offset +2 origin 0: key letters A, B, A -> groups 0 0 0 -> plain Porta with key A
  ok(C.poff_porta.encrypt('HELLO', C.poff_porta.keyFromValues({ keyword: 'A', offset: '+2', origin: '0' })) === C.porta.encrypt('HELLO', { keyword: 'A' }), 'Porta: a key letter shift inside one Porta group changes nothing');
  // ... and +3 origin 0: key letters A B C -> groups 0 0 1
  ok(C.poff_porta.encrypt('AAA', C.poff_porta.keyFromValues({ keyword: 'A', offset: '+3', origin: '0' })) === 'NNO', 'Porta vector');
}

// identities between placements and with the base ciphers
const zeroOff = { terms: [], origin: 1 };
for (let rep = 0; rep < 40; rep++) {
  const n = L.randInt(1, 150), pt = randText(n);
  const w = () => L.pickDictionaryWord(5, 9);
  const off = PO.randomOffset(0);
  const kw = w(), kw2 = w(), ind = w();
  // with no offset terms every type is its base cipher
  ok(C.poff_vigenere.encrypt(pt, { keyword: kw, offset: zeroOff }) === C.vigenere.encrypt(pt, { keyword: kw }), 'no offset: Vigenere');
  ok(C.poff_beaufort.encrypt(pt, { keyword: kw, offset: zeroOff }) === C.beaufort.encrypt(pt, { keyword: kw }), 'no offset: Beaufort');
  ok(C.poff_porta.encrypt(pt, { keyword: kw, offset: zeroOff }) === C.porta.encrypt(pt, { keyword: kw }), 'no offset: Porta');
  ok(C.poff_autokey.encrypt(pt, { primer: kw, offset: zeroOff }) === C.autokey.encrypt(pt, { primer: kw }), 'no offset: Autokey');
  for (const k of [1, 2, 3]) {
    for (const id of IDS.filter((x) => x.startsWith('poff_quagmire' + k))) {
      ok(C[id].encrypt(pt, { keyword: kw, indicator: ind, offset: zeroOff }) === C['quagmire' + k].encrypt(pt, { keyword1: kw, indicator: ind }), 'no offset: ' + id);
    }
  }
  for (const id of IDS.filter((x) => x.startsWith('poff_quagmire4'))) {
    ok(C[id].encrypt(pt, { keyword1: kw, keyword2: kw2, indicator: ind, offset: zeroOff }) === C.quagmire4.encrypt(pt, { keyword1: kw, keyword2: kw2, indicator: ind }), 'no offset: ' + id);
  }
  // offset on the ciphertext letter = base cipher, then the offset added
  const O = PO.offsets(n, off).map((v) => L.numLetter(v)).join('');
  const addO = (s) => s.split('').map((ch, i) => L.numLetter(L.letterNum(ch) + L.letterNum(O[i]))).join('');
  ok(C.poff_vigenere.encrypt(pt, { keyword: kw, offset: off }) === addO(C.vigenere.encrypt(pt, { keyword: kw })), 'Vigenere: base then offset');
  ok(C.poff_quagmire3.encrypt(pt, { keyword: kw, indicator: ind, offset: off }) === addO(C.quagmire3.encrypt(pt, { keyword1: kw, indicator: ind })), 'Quagmire III (ct): base then offset');
  ok(C.poff_quagmire3_pt.encrypt(pt, { keyword: kw, indicator: ind, offset: off }) === C.quagmire3.encrypt(addO(pt), { keyword1: kw, indicator: ind }), 'Quagmire III (pt): offset then base');
  // Quagmire I: ciphertext alphabet straight, so the key shift and the ciphertext letter are the same placement
  const T1 = PO.quagTableau(1, { keyword: kw, indicator: ind });
  ok(T1.AC === L.ALPHABET, 'Quagmire I ciphertext alphabet is straight');
  // Quagmire II: plaintext alphabet straight, so the key shift and the plaintext letter are the same placement
  ok(C.poff_quagmire2_key.encrypt(pt, { keyword: kw, indicator: ind, offset: off }) === C.quagmire2.encrypt(addO(pt), { keyword1: kw, indicator: ind }), 'Quagmire II: key shift = plaintext letter');
  // Quagmire III with a straight alphabet (keyword A) is Vigenere: all three placements agree
  const a3 = (id) => C[id].encrypt(pt, { keyword: 'A', indicator: ind, offset: off });
  ok(a3('poff_quagmire3') === a3('poff_quagmire3_pt') && a3('poff_quagmire3') === a3('poff_quagmire3_key')
    && a3('poff_quagmire3') === C.poff_vigenere.encrypt(pt, { keyword: ind, offset: off }), 'straight-alphabet Quagmire III = Vigenere, every placement');
}

// the bulk generator, as the page runs it
G.generateBulkAsync({
  cipherIds: IDS, lengthSpec: { min: 60, max: 408 }, quantity: 4, isCancelled: () => false,
  onCipherDone: (cipherId, results, skipped) => {
    ok(results.length === 4 && skipped === 0, 'generateBulkAsync: ' + cipherId + ' produced 4 rows');
    results.forEach((r) => ok(r.ciphertext.length >= 60 && r.ciphertext.length <= 408 && r.ciphertext.length === r.plaintextNoSpaces.length && r.cipherLabel === C[cipherId].label, 'generateBulkAsync: ' + cipherId + ' row'));
  },
  onAllDone: (byType) => {
    ok(byType.length === IDS.length, 'generateBulkAsync: every position-offset type ran');
    console.log('\n=== TOTAL: ' + checks + ' checks, ' + failures + ' failures ===');
    process.exit(failures ? 1 : 0);
  },
  onError: (e, id) => { failures++; checks++; console.log('FAIL: generateBulkAsync ' + id + ': ' + e.message); },
});
