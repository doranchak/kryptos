// Node self-test for js/ciphers_collection.js and js/ciphers_collection_machines.js (the cipher
// types added from the misc-crypto-mysteries collection): round trips for random keys, form values,
// ciphertext normalisation, known-answer vectors, and the bulk generator.
//   node scripts/test_ciphers_collection.js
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
load('js/ciphers_collection.js');
load('js/ciphers_collection_machines.js');
load('js/generator.js');
const L = global.CipherLib, G = global.CipherGenerator, C = L.CIPHERS, K = L.collection, M = L.collectionMachines;
let checks = 0, failures = 0;
const ok = (c, msg) => { checks++; if (!c) { failures++; if (failures < 60) console.log('FAIL: ' + msg); } };
const eq = (a, b, msg) => ok(a === b, msg + (a === b ? '' : `\n   got:      ${String(a).slice(0, 160)}\n   expected: ${String(b).slice(0, 160)}`));
const randText = (n) => { let s = ''; for (let i = 0; i < n; i++) s += L.ALPHABET[L.randInt(0, 25)]; return s; };
const ADDED = K.ADDED;
const SLOW = new Set(['coll_md5_words', 'coll_aes_openssl', 'coll_sigaba', 'coll_brainfuck']);

ok(ADDED.length >= 90, 'collection types registered: ' + ADDED.length);
ok(new Set(ADDED).size === ADDED.length, 'collection ids are unique');

// What decryption should give back for the plaintext as the generator passes it.
function expected(def, ptIn) {
  if (def.rtNorm) return def.rtNorm(ptIn);
  return def.textKind === 'letters' ? L.onlyLetters(ptIn) : ptIn;
}

// ------------------------------------------------------------------
// Round trips for every added type
// ------------------------------------------------------------------
const LENS = [1, 5, 13, 40, 97, 200];
for (const id of ADDED) {
  const def = C[id];
  ok(def && typeof def.label === 'string' && def.label.length > 0, id + ': label');
  ok(typeof def.hint === 'string' && def.hint.length > 20, id + ': hint');
  ok(Array.isArray(def.collectionTypes) && def.collectionTypes.length > 0, id + ': collection types');
  ok(Array.isArray(def.fields), id + ': fields');
  const reps = SLOW.has(id) ? 6 : 24;
  for (let rep = 0; rep < reps; rep++) {
    const n = LENS[rep % LENS.length];
    let seq = null;
    for (let tries = 0; !seq && tries < 8; tries++) seq = G.pickPlaintextSequence(n);
    if (!seq) { if (id === 'coll_md5_words') continue; seq = { words: [randText(n)] }; }
    const ptIn = def.wordAware ? seq.words.join(' ') : seq.words.join('');
    let stage = 'randomKey';
    try {
      const { key, values } = def.randomKey({ ptLength: ptIn.length, precedingText: seq.precedingText });
      stage = 'encrypt';
      const ct = def.encrypt(ptIn, key);
      ok(typeof ct === 'string' && ct.length > 0, id + ': non-empty ciphertext');
      const want = expected(def, ptIn);
      stage = 'decrypt';
      // rtNorm is idempotent, so it also maps a decryption that keeps some
      // word breaks (nomenclator, one-part code) onto the expected letters
      const back = (c, k) => { const d = def.decrypt(c, k); return def.rtNorm ? def.rtNorm(d) : d; };
      eq(back(ct, key), want, `${id} n=${n}: round trip [${def.keyInfo(key)}]`);
      stage = 'normalizeCiphertext';
      const ctN = def.normalizeCiphertext ? def.normalizeCiphertext(ct) : ct;
      eq(back(ctN, key), want, `${id} n=${n}: round trip after ciphertext normalisation`);
      if (def.normalizePlaintext) eq(expected(def, def.normalizePlaintext(ptIn)), want, `${id}: plaintext normaliser keeps the generator's text`);
      stage = 'keyFromValues';
      const key2 = def.keyFromValues(JSON.parse(JSON.stringify(values)));
      eq(back(def.encrypt(ptIn, key2), key2), want, `${id} n=${n}: form values rebuild a working key`);
      eq(def.keyInfo(key2), def.keyInfo(key), `${id}: form values give the same key info`);
      eq(back(ct, key2), want, `${id} n=${n}: rebuilt key decrypts the original ciphertext`);
    } catch (e) { ok(false, `${id} n=${n}: ${stage} threw ${e.message}`); }
  }
}

// ------------------------------------------------------------------
// Known-answer vectors
// ------------------------------------------------------------------
const run = (id, values, pt) => { const d = C[id]; const k = d.keyFromValues(values); return d.encrypt(pt, k); };
const unrun = (id, values, ct) => { const d = C[id]; const k = d.keyFromValues(values); return d.decrypt(ct, k); };
eq(run('coll_caesar', { shift: '3' }, 'ATTACKATDAWN'), 'DWWDFNDWGDZQ', 'Caesar 3');
eq(run('coll_atbash', {}, 'WIZARD'), 'DRAZIW', 'Atbash');
// Homophonic Playfair, keyword PLAYFAIR 7x7: square rows PLAYFIR / ⍗●N■⍖♂B / T♆♇ZW♃☿ / ⚴☉◓VGXH / ⍑⍤◐C◖ⵆJ / S⍚U⍐OEⵑ / ⏃QKM⍎D¶
// (E = ⍗ ⍖ ⵆ ⍚ E ¶). Hand-checked: M(6,3) + E(5,5) rectangle -> D ⍐; LL (one cell) -> cell below-right twice = N N;
// P L same row -> L A; P T same column -> ⍗ ⚴.
{ const hp = { keyword: 'PLAYFAIR', size: '7x7' };
  ok(C.coll_homophonic_playfair.keyInfo(C.coll_homophonic_playfair.keyFromValues(hp)).includes('square=PLAYFIR/⍗●N■⍖♂B/T♆♇ZW♃☿/⚴☉◓VGXH/⍑⍤◐C◖ⵆJ/S⍚U⍐OEⵑ/⏃QKM⍎D¶'), 'Homophonic Playfair square for PLAYFAIR 7x7');
  eq(unrun('coll_homophonic_playfair', hp, 'D ⍐ N N L A ⍗ ⚴'), 'MELLPLPT', 'Homophonic Playfair hand-checked pairs');
  eq(run('coll_homophonic_playfair', hp, 'PLPT'), 'L A ⍗ ⚴', 'Homophonic Playfair single-cell letters encrypt deterministically'); }
eq(run('coll_rot47', {}, 'Hello, World!'), 'w6==@[ (@C=5P', 'ROT47');
eq(run('coll_affine', { a: '5', b: '8' }, 'AFFINECIPHER'), 'IHHWVCSWFRCP', 'Affine 5,8');
eq(run('coll_a1z26', { format: 'dash', keyword: '', start: '1' }, 'HELLO'), '8-5-12-12-15', 'A1Z26');
eq(run('coll_a1z26', { format: 'zero', keyword: '', start: '1' }, 'FIND IT'), '6 9 14 4 0 9 20', 'A1Z26 zero layout (0 = word break)');
eq(unrun('coll_a1z26', { format: 'zero', keyword: '', start: '1' }, '20 8 5 18 5 0 9 19 0 19 5 3 18 5 20 0 4 1 20 1 0 16 21 26 26 12 5 19 0 9 14 19 9 4 5 0 20 8 9 19 0 9 13 1 7 5 0 6 9 14 4 0 9 20'), 'THERE IS SECRET DATA PUZZLES INSIDE THIS IMAGE FIND IT', 'A1Z26 zero layout: r/ciphers 1yup5mr body');
eq(run('coll_polybius', { size: '5', keyword: '', labels: '12345' }, 'HELLO'), '2315313134', 'Polybius 5x5');
eq(run('coll_morse', { dot: '.', dash: '-' }, 'SOS HELP'), '... --- ... / .... . .-.. .--.', 'Morse');
eq(run('coll_base64', { alphabet: '' }, 'Hello'), 'SGVsbG8=', 'Base64');
eq(run('coll_base32', {}, 'foobar'), 'MZXW6YTBOI======', 'Base32 (RFC 4648)');
eq(run('coll_ascii_hex', {}, 'Hi!'), '48 69 21', 'ASCII hex');
eq(run('coll_ascii_binary', {}, 'A'), '01000001', 'ASCII binary');
eq(run('coll_tap_code', {}, 'WATER'), '..... .. / . . / .... .... / . ..... / .... ..', 'Tap code');
eq(unrun('coll_tap_code', {}, run('coll_tap_code', {}, 'KICK')), 'CICC', 'Tap code: K is sent as C');
eq(run('coll_vowel_cipher', { keyword: 'VOWEL' }, 'H'), 'O4', 'Vowel cipher: H = O4 with keyword VOWEL');
eq(run('coll_bacon', { version: '26', symbols: 'AB' }, 'J'), 'ABAAB', 'Bacon 26-letter J');
eq(run('coll_bacon', { version: '24', symbols: 'AB' }, 'JK'), 'ABAAA ABAAB', 'Bacon 24-letter: J = I, K = ABAAB');
eq(run('coll_keypad_multitap', {}, 'HELLO'), '44 33 555 555 666', 'phone multi-tap');
eq(run('coll_jis_kana_keyboard', {}, 'ZANGI'), 'つちみきに', 'JIS kana keyboard: ZANGI typed with kana input on');
eq(unrun('coll_jis_kana_keyboard', {}, 'かな'), 'TU', 'JIS kana keyboard decode');
eq(run('coll_pager_code', {}, 'KY'), '3650', 'pocket-bell pager code: KY = 3650');
eq(unrun('coll_pager_code', {}, '16 66'), 'AZ', 'pocket-bell pager code decode A=16 Z=66');
eq(run('coll_braille', {}, 'AB'), '⠁⠃', 'Braille');
eq(run('coll_fancy_text_font', { style: 'yi', zalgo: '0' }, 'WHARKS'), 'ꅐꁝꋬꋪꀘꇙ', 'Fancy-text Yi font (nautc style 28): WHARKS');
eq(unrun('coll_fancy_text_font', { style: 'bold', zalgo: '0' }, 'ꅐꁝꋬꋪꀘꇙ 𝐇𝐈 Ⓗⓘ'), 'WHARKS HI HI', 'Fancy-text decode reads every style');
eq(unrun('coll_fancy_text_font', { style: 'yi', zalgo: '0' }, 'l̷̢̫o̶̯͐ş̵̍ ṉ̵̇ẹ̷̽'), 'LOS NE', 'Fancy-text decode strips zalgo marks');
eq(Array.from(run('coll_fancy_text_font', { style: 'circled', zalgo: '5' }, 'AA')).length, 12, 'Fancy-text zalgo: 5 marks per letter');
eq(unrun('coll_morse', { dot: '0', dash: '1' }, '0000 0 0100 0100 111 / 011 111 010 0100 100'), 'HELLO WORLD', 'Morse decode with 0/1 symbols');

// MD5 (RFC 1321) and AES (FIPS-197)
eq(M.md5Hex(''), 'd41d8cd98f00b204e9800998ecf8427e', 'MD5("")');
eq(M.md5Hex('abc'), '900150983cd24fb0d6963f7d28e17f72', 'MD5("abc")');
eq(M.md5Hex('The quick brown fox jumps over the lazy dog'), '9e107d9d372bb6826bd81d3542a419d6', 'MD5(fox)');
eq(M.md5Hex('a'.repeat(1000)), 'cabe45dcc9ae5b66ba86600cca6b8ba8', 'MD5(1000 x a), multi-block');
ok(M.SBOX[0] === 0x63 && M.SBOX[1] === 0x7c && M.SBOX[0x53] === 0xed, 'AES S-box');
const hex = (b) => b.map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => s.match(/../g).map((h) => parseInt(h, 16));
const fipsPt = unhex('00112233445566778899aabbccddeeff');
const k128 = M.aesExpand(unhex('000102030405060708090a0b0c0d0e0f'));
eq(hex(M.aesBlock(fipsPt, k128, false)), '69c4e0d86a7b0430d8cdb78070b4c55a', 'AES-128 FIPS-197 C.1');
eq(hex(M.aesBlock(unhex('69c4e0d86a7b0430d8cdb78070b4c55a'), k128, true)), hex(fipsPt), 'AES-128 inverse');
const k256 = M.aesExpand(unhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'));
eq(hex(M.aesBlock(fipsPt, k256, false)), '8ea2b7ca516745bfeafc49904b496089', 'AES-256 FIPS-197 C.3');
// printf 'ATTACK AT DAWN' | openssl enc -aes-256-cbc -md md5 -a -pass pass:secret   (OpenSSL 3.6, random salt)
eq(unrun('coll_aes_openssl', { key: 'secret', salt: '' }, 'U2FsdGVkX19dugjjdSe9eyI/l2VQY2dY4zPoWneJBs4='), 'ATTACK AT DAWN', 'AES-256-CBC: decrypts OpenSSL output');
// the same with -S 0102030405060708 (OpenSSL 3 then omits the header, so "Salted__" + salt was prepended by hand)
const OPENSSL_CT = 'U2FsdGVkX18BAgMEBQYHCNaJVQLPGy8mpU/ALSnIwPI=';
eq(unrun('coll_aes_openssl', { key: 'secret', salt: '' }, OPENSSL_CT), 'ATTACK AT DAWN', 'AES-256-CBC: decrypts OpenSSL output, fixed salt');
eq(run('coll_aes_openssl', { key: 'secret', salt: '0102030405060708' }, 'ATTACK AT DAWN'), OPENSSL_CT, 'AES-256-CBC: same bytes as OpenSSL with that salt');
// RC4
eq(run('coll_rc4_bytes', { key: 'Key' }, 'Plaintext'), 'BBF316E8D940AF0AD3', 'RC4 Key/Plaintext');
eq(run('coll_rc4_bytes', { key: 'Wiki' }, 'pedia'), '1021BF0420', 'RC4 Wiki/pedia');
// XOR
eq(run('coll_xor', { key: 'ICE', format: 'hex' }, 'Burning'), '0B3637272A2B2E', 'repeating-key XOR');
// RSA
eq(run('coll_rsa_letters', { p: '61', q: '53', e: '17' }, 'AB'), '1 1752', 'RSA n=3233 e=17: A=1 -> 1, B=2 -> 2^17 mod 3233 = 1752');
// Brainfuck
eq(M.bfRun('++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.').map((c) => String.fromCharCode(c)).join(''), 'Hello', 'Brainfuck interpreter');

// Enigma M4 = Enigma I when Beta/Gamma sit at A, ring 1, with the matching thin reflector
for (let rep = 0; rep < 40; rep++) {
  const rotors = L.shuffled(['I', 'II', 'III', 'IV', 'V']).slice(0, 3);
  const rings = [1, 2, 3].map(() => L.randInt(1, 26));
  const pos = [1, 2, 3].map(() => L.ALPHABET[L.randInt(0, 25)]).join('');
  const plugs = 'AT BL DF GJ HM NW';
  const pt = randText(120);
  const refl = rep % 2 ? 'C' : 'B';
  const m4 = run('coll_enigma_m4', { rotors: (refl === 'B' ? 'Beta-' : 'Gamma-') + rotors.join('-'), rings: '1-' + rings.join('-'), positions: 'A' + pos, reflector: refl, plugboard: plugs }, pt);
  const e1vals = { rotors: rotors.join('-'), ringSettings: rings.join('-'), initialPositions: pos, reflector: refl, plugboard: plugs };
  const e1 = C.enigma.encrypt(pt, C.enigma.keyFromValues(e1vals));
  eq(m4, e1, `Enigma M4 (${refl === 'B' ? 'Beta' : 'Gamma'} at A) = Enigma I reflector ${refl}, ${rotors.join('-')} rings ${rings.join('-')} pos ${pos}`);
}

// SIGABA: the MysteryTwister C3 CSP-889 part 3 key decrypts its ciphertext
{
  const ct = 'LODNXDIGHNEDXZWJNSUKVDCMPICFHDDYFGJVNBRISOSOYRNGYDEPWGHECWTHJFDCATWLYBGHXILSCPFWNBTMSGITTDYCITTEPUJDRLKYZHRZIGMXNPVOCOXZTOOTXVARHPNNVLMNGHXEABCBWGXZPMVSXTBMRTMQKLVUUKJNVPCADGQPEAFYCASAMRBUZPJJJZJSTDRX';
  const pt = 'WHENUSINGACIPHERTHEORIGINALINFORMATIONISKNOWNASPLAINTEXTANDTHEENCRYPTEDFORMASCIPHERTEXTTHECIPHERTEXTREALLYCOOLYOUSOLVEDTHELASTCHALLENGETHESOLUTIONISBETWEENXESXFOURSIXONENINEFOURFIVESIXONESEVENONEFOURX';
  const v = { model: '889', key: '6R1R9R5R3N8N4N7N0N2N23104NNSANIKVTI75378' };
  eq(unrun('coll_sigaba', v, ct), pt, 'SIGABA CSP-889 MTC3 part 3 decrypts');
  eq(run('coll_sigaba', v, pt), ct, 'SIGABA CSP-889 MTC3 part 3 encrypts back');
}

// Hagelin M-209: the three key lists of the m209 Python package's tests (github.com/gremmie/m209,
// m209/tests/test_converter.py; Mark J. Blair's AA and YL lists), 26 A's from wheels AAAAAA
{
  const V = [
    ['0-4 0-5*4 0-6*6 1-0*5 1-2 1-5*4 3-0*3 3-4 3-6 5-6', 'FGIKOPRSUVWYZ DFGKLMOTUY ADEFGIORTUVX ACFGHILMRSU BCDEFJKLPS EFGHIJLMNP', 'QLRRN TPTFU TRPTN MWQTV JLIJE J'],
    ['1-0 2-0*4 0-3 0-4*3 0-5*3 0-6*11 2-5 2-6 3-4 4-5', 'BFJKLOSTUWXZ ABDJKLMORTUV EHJKNPQRSX ABCHIJLMPQR BCDGJLNOPQS AEFHIJP', 'OZGPK AFVAJ JYRZW LRJEG MOVLU M'],
    ['1-0 2-0*8 0-3*7 0-4*5 0-5*2 1-5 1-6 3-4 4-5', 'BCEJOPSTUVXY ACDHJLMNOQRUYZ AEHJLOQRUV DFGILMNPQS CEHIJLNPS ACDFHIMN', 'TNMYS CRMKK UHLKW LDQHM RQOLW R'],
  ];
  V.forEach(([lugs, pins, ct], i) => {
    const v = { lugs, pins, positions: 'AAAAAA' };
    eq(run('coll_m209', v, 'A'.repeat(26)), ct, `M-209 m209-package vector ${i + 1}`);
    eq(unrun('coll_m209', v, ct), 'A'.repeat(26), `M-209 vector ${i + 1} deciphers`);
  });
  const v = { lugs: V[0][0], pins: V[0][1], positions: 'YGXREL' };
  eq(run('coll_m209', v, 'ATTACK AT DAWN'), run('coll_m209', v, 'ATTACKZATZDAWN'), 'M-209: a space is sent as Z');
  eq(unrun('coll_m209', v, run('coll_m209', v, 'ATTACK AT DAWN')), 'ATTACK AT DAWN', 'M-209: Z deciphers to a space');
}

// Dummy groups (Sebastian, 1968): groups 5 and 10 are filler, struck out on decryption
{
  const k = { size: '5', positions: '5,10' };
  const pt = 'ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQ';
  const ct = run('coll_dummy_groups', k, pt);
  const g = ct.split(' ');
  eq(g.length, 11, 'Dummy groups: 9 message groups + 2 dummies');
  eq(g.filter((x, i) => i !== 4 && i !== 9).join(''), pt, 'Dummy groups: message groups untouched and in order');
  eq(unrun('coll_dummy_groups', k, ct), pt, 'Dummy groups round trip');
  eq(unrun('coll_dummy_groups', { size: '5', positions: '30' }, run('coll_dummy_groups', { size: '5', positions: '30' }, pt)), pt, 'Dummy group past the end is skipped');
  const kc = { s1_keyword: 'WORMWOOD', s2_keyword: 'SCRUB', s3_size: '5', s3_positions: '5,10' };
  const msg = 'HESHIDINGINAFLATNEARTHEPRISONANDLEAVESBYVAN';
  eq(unrun('coll_c_sub_columnar_dummies', kc, run('coll_c_sub_columnar_dummies', kc, msg)), msg, 'Substitution -> columnar -> dummy groups round trip');
}

// A1Z26 length-key grid: r/codes 8y1ffl (u/FoldingPapers, 2018), the 13x14 grid as posted, X and all
{
  const k = { width: '13', before: '2', between: '5', after: '5', decoys: 'constants' };
  const grid = ['2 7 5 3 1 0 5 7 7 8 4 6 7', '5 9 7 0 8 9 9 8 2 3 6 0 7', '1 2 2 1 2 1 2 2 0 0 X 0 0', '3 2 4 6 5 9 2 6 5 3 5 8 8',
    '1 4 1 6 7 3 2 2 3 7 0 9 7', '1 3 1 5 3 8 1 6 6 4 1 2 1', '9 0 7 6 4 0 3 2 5 3 1 0 4', '5 7 9 4 0 4 9 0 1 8 8 9 6',
    '3 1 5 1 4 7 1 8 1 2 0 1 9', '7 1 8 2 8 1 8 2 7 4 5 9 0', '9 3 9 9 7 0 4 6 2 2 3 7 8', '6 0 6 4 5 3 7 1 5 1 6 1 1',
    '2 4 6 5 9 7 6 0 3 6 2 8 2', '1 9 1 5 9 8 6 2 8 7 3 2 9'].join('\n');
  eq(unrun('coll_a1z26_length_key_grid', k, grid), 'CONGRATS', 'Length-key grid: r/codes 8y1ffl row 3 cuts row 9 into CONGRATS');
  eq(unrun('coll_a1z26_length_key_grid', k, C.coll_a1z26_length_key_grid.normalizeCiphertext(grid)), 'CONGRATS', 'Length-key grid: same after ciphertext normalisation');
  const rows = run('coll_a1z26_length_key_grid', k, 'CONGRATS').split('\n');
  eq(rows.length, 14, 'Length-key grid: CONGRATS at width 13 gives the 14-row layout');
  eq(rows[2] + ' ' + rows[8], '1221212200000 3151471812019', 'Length-key grid: key row 3 and message row 9 as in the original');
  const long = run('coll_a1z26_length_key_grid', { width: '10', before: '0', between: '1', after: '0', decoys: 'random' }, 'ZZZZZZ');
  eq(long.split('\n').filter((r, i) => i % 3 === 0).join(' '), '2222200000 2000000000', 'Length-key grid: numbers that do not fit start a new block');
}

// Alberti disk: capitals reset the disk, the rest decodes
{
  const k = { keyword: 'ALBERTI', index: 'g', every: '5' };
  const ct = run('coll_alberti_disk', k, 'HELLOWORLDAGAIN');
  ok(/^[A-Z][a-z]{5}[A-Z][a-z]{5}[A-Z][a-z]{5}$/.test(ct), 'Alberti: a capital every 5 letters: ' + ct);
  eq(unrun('coll_alberti_disk', k, ct), 'HELLOWORLDAGAIN', 'Alberti round trip');
  // index g under capital G: no turn, so P -> the inner letter at P
  const inner = L.keyedAlphabet26('ALBERTI');
  const shift0 = 'G' + 'HELLO'.split('').map((ch) => inner[(L.letterNum(ch) - (6 - inner.indexOf('G')) + 26) % 26].toLowerCase()).join('');
  eq(unrun('coll_alberti_disk', k, shift0), 'HELLO', 'Alberti: index under its capital');
}

// Two-line pair cipher: the worked examples of misc-crypto-mysteries inherited-grandfather-cipher
eq(unrun('coll_two_line_pair', {}, 'MBKCLACTAAACHZ\nXJZHYCZWLEDJIO'), 'FFFFFOBVIOUSSS', 'two-line pair cipher: report examples MX BJ KZ CH LY = F, AC CZ TW AL AE AD CJ = OBVIOUS, HI ZO = S');
eq(unrun('coll_two_line_pair', {}, 'MXBJKZ'), 'FFF', 'two-line pair cipher: pairs on one line');
// Keyed S-box autokey: the S-box only relabels, so "ab" and "ba" give the same second symbol
{
  const v = { key: 'honeybee' };
  ok(run('coll_sbox_autokey', v, 'ab')[1] === run('coll_sbox_autokey', v, 'ba')[1], 'S-box autokey: ab and ba share their second symbol');
  eq(unrun('coll_sbox_autokey', v, run('coll_sbox_autokey', v, 'According to all known laws of aviation, ...')), 'According to all known laws of aviation, ...', 'S-box autokey: printable round trip');
}
// Spanish strip cipher: every number 00-99 is in the table once, 3-4 per column, one per decade
{
  const d = C.coll_spanish_strip, k = d.keyFromValues({ table: 'PILAR', keyword: 'CRYPTOOL', position: 'BC' });
  const all = k.cols.flat().sort();
  ok(all.length === 100 && new Set(all).size === 100 && k.cols.every((c) => c.length >= 3 && c.length <= 4 && new Set(c.map((n) => n[0])).size === c.length), 'strip cipher table: 00-99 once each, 3-4 per column, distinct decades');
  // CRYPTOLABDEFGHIJKMNQSUVWXZ in rows of 7 (CRYPTOL / ABDEFGH / IJKMNQS / UVWXZ), read by columns
  eq(k.strip, 'CAIURBJVYDKWPEMXTFNZOGQLHS', 'strip cipher: CRYPTOOL strip read by columns of 7');
  ok(k.strip[k.colOf('B') + k.strip.indexOf('B') - k.colOf('B')] === 'B' && k.colOf('B') === 2, 'strip cipher: B in C puts strip B under alphabet C');
}
// Run lengths
eq(run('coll_c_binary_run_lengths', { s1_sep: 'space', s2_format: 'numbers' }, 'A'), '1 1 5 1', 'run lengths of A = 01000001');
// Roman numeral codes, code points, and the r/Decoders 1yu0ac3 outer layers
eq(run('coll_roman_codes', {}, 'HI MOM'), 'LXXII LXXIII XXXII LXXVII LXXIX LXXVII', 'Roman numeral codes');
eq(unrun('coll_roman_codes', {}, 'XLV XLVI XXXII XLVII'), '-. /', 'Roman numeral codes decode (Morse symbols)');
eq(unrun('coll_roman_codes', {}, 'XLV IIII XLVI'), '-?.', 'Roman numeral codes: non-canonical numeral marked ?');
eq(run('coll_codepoints_base', { base: '8' }, ' \u{1F436}.'), '40 372066 56', 'code points in octal: space, dog face, full stop');
eq(unrun('coll_codepoints_base', { base: '16' }, '48 1F436'), 'H\u{1F436}', 'code points in hex decode');
{
  const v = { s1_dot: '.', s1_dash: '-', s3_direction: 'left', s3_amount: '1', s4_k: 'ꓘ' };
  // "1" = .---- ; the post ends with exactly these five tokens
  eq(run('coll_c_morse_roman_keyboard_upside', v, '1'), 'ƆꓘZ ƆꓘZ ƆꓘZ ƆꓘZ ∩ƆꓘZ', '1yu0ac3 outer layers: encode "1"');
  // the post's first eleven tokens are the hex code 30 (read backwards)
  eq(unrun('coll_c_morse_roman_keyboard_upside', v, 'ƆꓘZ ƆꓘZ ƆꓘZ ƆꓘZ ƆꓘZ ∩∩ZZZ ƆꓘZ ƆꓘZ ∩ƆꓘZ ∩ƆꓘZ ∩ƆꓘZ'), '30', '1yu0ac3 outer layers: decode post start');
  eq(unrun('coll_c_morse_roman_keyboard_upside', v, 'Ɔ⋊Z Ɔ⋊Z Ɔ⋊Z Ɔ⋊Z ∩Ɔ⋊Z'), '1', 'upside-down text accepts ⋊ for K too');
  eq(run('coll_c_morse_roman_keyboard_upside', Object.assign({}, v, { s4_k: '⋊' }), '1'), 'Ɔ⋊Z Ɔ⋊Z Ɔ⋊Z Ɔ⋊Z ∩Ɔ⋊Z', 'upside-down text with ⋊');
}

// two-variant symbol alphabet: 52 distinct tokens, variants alternate, both decode
{
  const d = C.coll_symbol_alphabet_two_variants;
  for (let seed = 1; seed <= 30; seed++) {
    for (const style of ['symbols', 'lookalike']) {
      for (const choice of ['alternate', 'random']) {
        const k = d.keyFromValues({ style, keyword: L.ALPHABET.slice(seed % 21, seed % 21 + 5) + seed, choice, table: '' });
        ok(new Set(k.pairs.flat()).size === 52, `two-variant ${style} seed ${seed}: 52 distinct tokens`);
        const pt = 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOGSEESTARSTARE';
        eq(d.decrypt(d.encrypt(pt, k), k), pt, `two-variant ${style}/${choice} seed ${seed}: round trip`);
      }
    }
  }
  const table = L.ALPHABET.split('').map((ch, i) => `${ch}=${ch.toLowerCase()}1/${ch.toLowerCase()}2`).join(' ');
  eq(run('coll_symbol_alphabet_two_variants', { choice: 'alternate', table }, 'AABAB'), 'a1 a2 b1 a1 b2', 'two-variant custom table: variants alternate per letter');
  eq(unrun('coll_symbol_alphabet_two_variants', { choice: 'alternate', table }, 'a2 b1 a1 z2'), 'ABAZ', 'two-variant custom table: either variant decodes');
}

// decorated-glyph homophonic alphabet (r/Decoders 1yt4yln): 57 distinct tokens, frequency-scaled counts
{
  const d = C.coll_symbol_alphabet_marked_homophones;
  for (let seed = 1; seed <= 30; seed++) {
    for (const choice of ['random', 'cycle']) {
      const k = d.keyFromValues({ keyword: L.ALPHABET.slice(seed % 21, seed % 21 + 5) + seed, choice, table: '' });
      ok(new Set(k.lists.flat()).size === 57, `marked homophones seed ${seed}: 57 distinct tokens`);
      ok(k.lists[4].length === 6 && k.lists[25].length === 1, `marked homophones seed ${seed}: E has 6, Z has 1`);
      const pt = 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOGSEESTARSTAREEEEEE';
      eq(d.decrypt(d.encrypt(pt, k), k), pt, `marked homophones ${choice} seed ${seed}: round trip`);
    }
  }
  const table = L.ALPHABET.split('').map((ch) => (ch === 'E' ? 'E=Δ/î/g' : `${ch}=${ch.toLowerCase()}\u0307`)).join(' ');
  eq(run('coll_symbol_alphabet_marked_homophones', { choice: 'cycle', table }, 'EEEEB'), 'Δ î g Δ b\u0307', 'marked homophones custom table: cycle through E glyphs');
  eq(unrun('coll_symbol_alphabet_marked_homophones', { choice: 'cycle', table }, 'g b\u0307 Δ'), 'EBE', 'marked homophones custom table: any homophone decodes');
}

// look-alike glyph pools: one token decodes to one letter
{
  const d = C.coll_symbol_alphabet;
  for (let seed = 1; seed <= 30; seed++) {
    for (const style of ['symbols', 'lookalike']) {
      const k = d.keyFromValues({ style, keyword: L.ALPHABET.slice(seed % 21, seed % 21 + 5) + seed, table: '' });
      const pt = 'THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG';
      eq(d.decrypt(d.encrypt(pt, k), k), pt, `symbol alphabet ${style} seed ${seed}: all 26 letters`);
    }
  }
}

// ------------------------------------------------------------------
// The bulk generator, as the page runs it
// ------------------------------------------------------------------
const BULK = ADDED.filter((id) => id !== 'coll_md5_words');
G.generateBulkAsync({
  cipherIds: BULK, lengthSpec: { min: 60, max: 408 }, quantity: 3, isCancelled: () => false,
  onCipherDone: (cipherId, results, skipped) => {
    ok(results.length === 3 && skipped === 0, `generateBulkAsync: ${cipherId} produced 3 rows (skipped ${skipped})`);
    results.forEach((r) => ok(r.ciphertext.length <= 408 && r.cipherLabel === C[cipherId].label, `generateBulkAsync: ${cipherId} row length ${r.ciphertext.length}`));
    const inRange = results.filter((r) => r.ciphertext.length >= 60).length;
    ok(inRange === results.length, `generateBulkAsync: ${cipherId} rows in 60-408 (${results.map((r) => r.ciphertext.length).join(',')})`);
  },
  onAllDone: (byType) => {
    ok(byType.length === BULK.length, 'generateBulkAsync: every collection type ran');
    console.log('\n=== TOTAL: ' + checks + ' checks, ' + failures + ' failures ===');
    process.exit(failures ? 1 : 0);
  },
  onError: (e, id) => { failures++; checks++; console.log('FAIL: generateBulkAsync ' + id + ': ' + e.message); },
});
