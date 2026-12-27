// Node self-test for js/ciphers_k4like.js (the K4-like layered schemes): round trips at many
// lengths, the manual-entry form values, two reference vectors, and the bulk generator.
//   node scripts/test_ciphers_k4like.js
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
load('js/generator.js');
const L = global.CipherLib, G = global.CipherGenerator, K = L.k4like;
let checks = 0, failures = 0;
const ok = (c, msg) => { checks++; if (!c) { failures++; if (failures < 40) console.log('FAIL: ' + msg); } };
const randText = (n) => { let s = ''; for (let i = 0; i < n; i++) s += L.ALPHABET[L.randInt(0, 25)]; return s; };
const registered = K.SCHEMES.filter((s) => L.CIPHERS[s.id] === s);
ok(registered.length === 41, 'registered K4-like schemes: ' + registered.length);
for (const id of ["k4l_vig_columns_read","k4l_vig_columnar","k4l_grid_autokey_2d","k4l_chain_route","k4l_vig_columns_write","k4l_route_ct_autokey","k4l_columns_vhill","k4l_ct_autokey","k4l_columns_row_step","k4l_columns_pt_autokey","k4l_chain_route_vig","k4l_vslide_columns","k4l_ct_autokey_vig","k4l_grid_autokey_2d_vig","k4l_frac_ct_autokey","k4l_chain","k4l_pt_autokey_vig","k4l_mtb_row_step","k4l_interrupted_key","k4l_q3_route","k4l_chain_row_step","k4l_mtf_vig","k4l_vslidegap_cols_read","k4l_chain_colwrite_vig","k4l_chain_row_step_columns","k4l_vslide_colwrite","k4l_mtb_row_step_columns","k4l_vslidegap_columns","k4l_mtf_vig_cols_read","k4l_pt_fib_autokey_vig","k4l_hslide_columns","k4l_pt_autokey_2d_vig","k4l_pt_autokey_cols_read","k4l_colmtf_vig_cols_read","k4l_chain_route_row_step","k4l_pt_autokey_2d_cols_read","k4l_pt_autokey_columns","k4l_hslide_cols_read","k4l_vslide_cols_read","k4l_pt_fib_autokey_cols_read","k4l_mtf_vig_columns"]) ok(!!L.CIPHERS[id] && /^K4-like: /.test(L.CIPHERS[id].label), id + ' is registered and labelled');

// every scheme of the library (registered or not) must round-trip
const LENS = [1, 2, 3, 5, 7, 8, 13, 14, 15, 21, 22, 49, 60, 96, 97, 98, 131, 200, 408];
for (const s of K.SCHEMES) {
  for (const theme of [false, true]) {
    for (let rep = 0; rep < 38; rep++) {
      const n = LENS[rep % LENS.length];
      const pt = rep % 3 === 0 ? randText(n) : (G.pickPlaintextSequence(n) || { words: [randText(n)] }).words.join('');
      try {
        const { key, values } = s.randomKey({ ptLength: n, theme });
        const ct = s.encrypt(pt, key);
        ok(ct.length === n && /^[A-Z]*$/.test(ct), s.id + ' n=' + n + ': ciphertext is letters of the same length');
        ok(s.decrypt(ct, key) === pt, s.id + ' n=' + n + ': round trip (' + s.keyInfo(key) + ')');
        ok(s.encrypt(pt, s.keyFromValues(values)) === ct, s.id + ' n=' + n + ': form values rebuild the key (' + s.keyInfo(key) + ')');
      } catch (e) { ok(false, s.id + ' n=' + n + ': threw ' + e.message); }
    }
  }
  ok(s.fields.length > 0 && typeof s.hint === 'string' && s.hint.length > 0, s.id + ': descriptor');
}
// reference vectors
{
  const s = K.byId.k4l_ct_autokey, key = s.keyFromValues({ s1_primer: 'KEY', s1_alph: '', s1_mode: 'vig' });
  ok(s.encrypt('ATTACK', key) === 'KXRKZB', 'grid autokey with a straight alphabet is the classical ciphertext autokey');
}
{
  const s = K.byId.k4l_q3_running;
  const key = s.keyFromValues({ s1_keyword: 'PALIMPSEST', s1_alph: 'KRYPTOS', s1_mode: 'vig', s2_keyText: 'A'.repeat(63), s2_alph: '', s2_mode: 'vig' });
  ok(s.encrypt(K.TEXTS.K1PT, key) === K.TEXTS.K1CT, 'the Quagmire III step with PALIMPSEST reproduces Kryptos K1');
  ok(K.TEXTS.K1PT.indexOf('BETWEENSUBTLESHADING') === 0, 'K1 plaintext preset');
}
{
  const s = K.byId.k4l_chain_addition, key = s.keyFromValues({ s1_primer: 'BCD', s1_base: '10', s1_alph: '', s1_mode: 'vig' });
  // primer 1 2 3, then 1+2, 2+3, 3+3, 3+5 ... = 1 2 3 3 5 6 8 1 4 9
  ok(s.encrypt('AAAAAAAAAA', key) === 'BCDDFGIBEJ', 'chain-addition key vector');
}
{
  const s = K.byId.k4l_interrupted_key, key = s.keyFromValues({ s1_keyword: 'ABCD', s1_letter: 'E', s1_on: 'pt', s1_alph: '', s1_mode: 'vig' });
  // key letters A B C D A ..., restarting after each plaintext E: T+A H+B E+C | S+A E+B | A+A
  ok(s.encrypt('THESEA', key) === 'TIGSFA', 'interrupted key vector');
}
{ // the layers of the model-16 variations, by hand
  const hs = K.layers.hslide();
  ok(hs.enc('ABCD', { keyword: 'B', alph: '' }) === 'BCDE' && hs.enc('AZ', { keyword: 'B', alph: '' }) === 'YB', 'Slidefair on neighbouring letters vector');
  ok(K.layers.vslidegap().enc('ABCD', { width: 1, gap: 2, keyword: 'B', alph: '' }) === 'BCBC', 'Slidefair on letters two rows apart vector');
  ok(K.layers.colmt({ end: 'front' }).enc('BBBA', { width: 2, keyword: 'A' }) === 'BBAB', 'move-to-front with one alphabet per column vector');
  ok(K.layers.autokey2({ feedback: 'pt' }).enc('CDEFGH', { primer: 'AB', alph: '', mode: 'vig' }) === 'CEGJMP', 'two-row plaintext autokey vector');
  ok(K.layers.colwrite().enc('ABCDE', { keyword: 'BA' }) === 'CADBE', 'written down keyword-ordered columns vector');
}
// the bulk generator, as the page runs it
G.generateBulkAsync({
  cipherIds: registered.map((s) => s.id), lengthSpec: { min: 60, max: 408 }, quantity: 4, isCancelled: () => false,
  onCipherDone: (cipherId, results, skipped) => {
    ok(results.length === 4 && skipped === 0, 'generateBulkAsync: ' + cipherId + ' produced 4 rows');
    results.forEach((r) => ok(r.ciphertext.length >= 60 && r.ciphertext.length <= 408 && r.ciphertext.length === r.plaintextNoSpaces.length && r.cipherLabel === L.CIPHERS[cipherId].label, 'generateBulkAsync: ' + cipherId + ' row'));
  },
  onAllDone: (byType) => {
    ok(byType.length === registered.length, 'generateBulkAsync: every K4-like type ran');
    console.log('\n=== TOTAL: ' + checks + ' checks, ' + failures + ' failures ===');
    process.exit(failures ? 1 : 0);
  },
  onError: (e, id) => { failures++; checks++; console.log('FAIL: generateBulkAsync ' + id + ': ' + e.message); },
});
