# Cipher Generator

A locally-stored, offline HTML+JS tool for manual encrypt/decrypt and bulk
generation of classical pen-and-paper cipher samples, for practice, testing
solvers, or building training/eval sets.

## Running it

Just open [index.html](index.html) in a browser. No server, no build step,
no network access required at runtime — all corpus text and dictionary data
is embedded directly into the page via `js/data/*.js`.

## Features

267 cipher types in all: the 95 described in this section, the 41
**K4-like** layered schemes and 14 **Position Offset** ciphers (sections
below), and 117 **collection types** (codes, encodings, hand ciphers,
machines and multi-stage pipelines taken from the misc-crypto-mysteries
collection; see "Collection types" at the end).

- **95 cipher types**: the 51 below, plus 44 **Solitaire / Chaocipher
  variants and relatives** (listed after them). The 51: simple substitution, homophonic substitution,
  **Chaocipher** (plus four Chaocipher-like variants: **Single Wheel**,
  **Symmetric Wheels**, **Adjustable Cut Point**, **Double Splice** - see
  below), **Move-to-Front substitution**, **Move-to-Back substitution**,
  **Dynamic Substitution**, autokey, columnar transposition, double columnar
  transposition, rail fence, Myszkowski transposition, ADFGX, ADFGVX, bifid,
  trifid, Quagmire I-IV, **Running Key**, **Running Key ACA**, **Running Key
  I-IV**, **running key + transposition**, **transposition + running key**,
  **Transcendental Running Key**, **Linear Congruential Keystream**,
  **Lagged Fibonacci Autokey**, **Cellular Automaton Running Key (Rule
  30)**, **Transposition: Periodic**, **Transposition: Inscription+Rotation**,
  Vigenère, Enigma, **Typex**, Beaufort, Porta, Playfair, Hill, scytale, **Solitaire
  (Pontifex)**, **Mirdek**, plus four **Control/Other** ciphers (Beat
  Cipher, Progressive Step Substitution, Seeded Noise Cipher, Parity-Class
  Substitution) seeded for a separate classifier-training project (see the
  `Control / Other` comment block in `js/ciphers.js` for the full
  rationale) rather than documented here in depth.
  - Move-to-Front / Move-to-Back substitution: a single keyed 26-letter
    alphabet acts as a self-modifying substitution table. To encrypt
    plaintext letter P, find P's current position in that alphabet (0-25) —
    that position, read straight off A=0..Z=25, is the ciphertext letter —
    then move P to the very front (MTF) or very back (MTB) of the alphabet,
    shifting the letters in between to fill the gap. Frequently-used letters
    drift toward the front (or back), so the effective shift changes with
    every single letter — a "self-organizing list" turned into a cipher.
  - Dynamic Substitution (Terry Ritter, 1990, "The Dynamic Substitution
    Combiner"): a keyed substitution table maps each plaintext letter to a
    ciphertext letter, exactly like ordinary simple substitution — except
    that after every letter, the table entry just used is swapped with the
    table entry at a second position, taken from a separate confusion
    keyword that cycles like a repeating Vigenère key. The confusion keyword
    stands in for Ritter's synchronized pseudo-random "Random In" stream —
    both encrypting and decrypting only need the same two keywords to
    reproduce the identical sequence of swaps, with no separate keystream to
    exchange. The table keeps re-arranging itself one exchange per letter,
    which is Ritter's whole point: the substitution never has a chance to
    settle down long enough for frequency analysis to characterize it.
  - Chaocipher (John F. Byrne): two 26-letter "disks" - a left (ciphertext)
    and right (plaintext) alphabet - that dynamically permute after every
    single letter (each disk rotates to bring the letter just used to
    position 0, then moves one more letter to position 13; the right disk
    takes one extra rotation step first), so the effective substitution
    never repeats.
  - The four Chaocipher variants are not Chaocipher itself - they're
    original mechanical tweaks meant to model what an independent
    cryptographer, who had never heard of Byrne's system, might plausibly
    invent along the way to (or past) the same core idea: a mixed alphabet
    that gets a small local splice - one letter pulled out and reinserted a
    fixed distance away - immediately after every letter, so the
    substitution keeps drifting and never repeats or fractionates. They're
    meant as instructive near-misses for anything trying to recognize
    Chaocipher from that family resemblance alone.
    - **Single Wheel**: the two-disk machine collapsed to one disk, with the
      ciphertext letter read off the point diametrically opposite the
      plaintext letter (13 positions away, its own inverse) instead of off a
      second disk.
    - **Symmetric Wheels**: Chaocipher's exact two-disk lookup, but without
      Byrne's one asymmetry - both disks are permuted by the identical rule
      instead of giving the plaintext disk an extra rotation step.
    - **Adjustable Cut Point**: Chaocipher's exact two-disk lookup and
      rotation rule, but the splice's reinsertion point (always the disk's
      antipodal point, position 13, in Byrne's design) is a chosen key
      parameter from 1-24 instead of a fixed constant - cut position 13 is
      mathematically identical to real Chaocipher, so this variant strictly
      generalizes it.
    - **Double Splice**: Chaocipher's exact two-disk lookup and permutation
      rule, applied twice per letter instead of once - the same "scramble it
      twice for extra security" instinct behind this tool's own Double
      Columnar Transposition, applied to a different cipher family.
  - Typex (British WW2 rotor machine): like Enigma, but 5 rotors instead of
    3 - the two nearest the keyboard/plugboard never step, only the three
    nearest the reflector do - each rotor can carry several stepping points
    (real rotor casings reportedly held 5, 7, or 9 notches, vs. Enigma's
    one) and can be inserted reversed (physically flipped, doubling the
    usable wirings per physical rotor), the plugboard is a full 26-letter
    substitution rather than swapped pairs, and the reflector is itself a
    configurable set of plugboard pairs. No genuine Typex rotor wiring has
    ever been declassified, so - unlike Enigma's historical rotors I-V -
    rotor/reflector/plugboard wiring is entered as free-text key material
    rather than chosen by name.
  - **Transcendental Running Key**, **Linear Congruential Keystream**,
    **Lagged Fibonacci Autokey**, and **Cellular Automaton Running Key
    (Rule 30)** are four unrelated cipher mechanisms grouped here because
    of what they have in common, not how they work: a classifier that
    flags ciphertext as "probably Chaocipher" is almost certainly not
    detecting Chaocipher's specific disk-splicing mechanism (that leaves no
    trace in ciphertext alone) - it's detecting a *statistical signature*:
    aperiodic (no repeating period a Kasiski/IC-style scan can find within
    a practical message length), close to flat letter frequency, and
    monoalphabetic-per-position (exactly one ciphertext letter per
    plaintext letter, no fractionation into coordinate pairs or blocks).
    That's an equivalence class, not a single mechanism, and Chaocipher
    (with its own four variants above) is only one inhabitant of it. Each
    of these four was chosen specifically because it lands in the same
    class by a completely different route: a transcendental constant's
    digit expansion, a numeric recurrence, a dual-tap autokey, and a
    cellular automaton. All four are additive stream ciphers at heart
    (C = P + K mod 26, once each one's own K is produced) - which "no
    detectable period" and "flat frequency" already implies is the
    easiest way to land in this class on purpose.
    - **Transcendental Running Key**: the key is "start at digit N of pi
      (or e)" - nothing else needs to be shared or stored, since anyone
      can independently recompute the same digits from the constant's own
      definition. Two decimal digits at a time (00-99, mod 26) become one
      keystream letter. Because pi and e are provably irrational, their
      expansions never repeat - there is no period at all, not just no
      *short* one - and their digits pass standard statistical randomness
      tests, which is exactly "flat frequency" for this purpose.
    - **Linear Congruential Keystream**: a hand-computable numeric
      recurrence, X[n+1] = (aX[n]+c) mod m - the same "linear congruential
      generator" family behind countless real pseudorandom number
      generators - reduced mod 26 for one keystream letter per step. Random
      keys always satisfy the Hull-Dobell theorem (full period, i.e. every
      one of the m possible states is visited before any repeat), so no
      period is detectable for any message well under m letters, even
      though - like Enigma/Typex's own rotor-cycle length - one technically
      exists.
    - **Lagged Fibonacci Autokey**: generalizes this tool's own Autokey
      (which reuses the plaintext itself, shifted by the primer length, as
      the running key) to two taps combined by addition, K[i] =
      P[i-lag1] + P[i-lag2] (mod 26) - the letter-cipher analogue of a
      lagged Fibonacci generator, a real family of PRNGs built the same
      way. The lag pairs offered are literally consecutive Fibonacci
      numbers, so "Fibonacci" describes both which positions feed the
      recurrence and the fact that it's a two-term additive recurrence at
      all.
    - **Cellular Automaton Running Key (Rule 30)**: Wolfram's "Rule 30"
      elementary cellular automaton (each cell's next state is left XOR
      (center OR right)) is a genuine real-world example of a simple
      deterministic rule producing output that passes standard randomness
      tests - a version of it was Mathematica's own default random-number
      generator for years, taking the center column's bit each generation.
      A keyword seeds the starting row; every 5 generations' worth of
      center-column bits become one keystream letter.
  - Solitaire, a.k.a. Pontifex (Bruce Schneier, from *Cryptonomicon*): a
    54-card deck (52 cards + 2 distinguishable jokers) generates a keystream
    by moving the jokers down 1 and 2 cards, triple-cutting around them,
    count-cutting by the bottom card's value, then reading off an output
    card by counting from the top card's value (skipping and retrying on a
    joker) - that keystream is added to the plaintext, letter by letter,
    using Solitaire's own 1-26 wraparound (not plain mod-26 addition). Keyed
    by a passphrase (Schneier's "keying method 3": a count-cut by each
    passphrase letter's value, once per letter, before generating any
    keystream).
  - Mirdek (Paul Crowley): two 26-card piles, one per colour, each a
    permutation of A-Z. A counted cut (draw the other pile's top card, cut
    this pile by its 1-26 value) and a letter search (deal cards onto two
    alternating piles until a target letter appears, then reassemble) drive
    setup (initialisation, keying, mixing) and encryption. Each plaintext
    letter is searched for in the left pile after a counted cut; however
    many cards that took (as a letter, A=1) is the ciphertext. Ciphertext is
    always 25 letters longer than the plaintext, since a random 25-letter
    initialization vector is prepended (needed to reconstruct the starting
    "right" pile) - decryption reads it back off the ciphertext itself, so
    only the passphrase needs to be shared out of band.
  - Running Key is the "unkeyed" case: both plaintext and ciphertext
    alphabets are straight A-Z, key = a long, non-repeating passage of text
    at least as long as the plaintext.
  - Running Key ACA is the [ACA "Cryptogram" RUNNING KEY
    variant](https://www.cryptogram.org/downloads/aca.info/ciphers/RunningKey.pdf):
    a single passage is split in half; the first half is never transmitted
    and exists purely as the key for encrypting the second half (same
    straight-Vigenère math as plain Running Key). What makes it the ACA
    variant is that the key is a genuine continuation of the same passage,
    not unrelated text — in generation mode the key is sourced as the text
    immediately preceding the chosen plaintext in the same corpus source
    (falling back to an unrelated excerpt only when the plaintext was
    selected too close to the start of its source to have that much
    preceding context), so key + plaintext read as one continuous passage.
  - Running Key I-IV apply Quagmire I-IV's four plain/cipher-alphabet
    combinations (I: keyed plaintext alphabet; II: keyed ciphertext
    alphabet; III: one keyword keys both, as in Kryptos K1/K2; IV:
    independent keywords key each side) but replace Quagmire's short,
    cycling indicator word with that same kind of running key text — one key
    letter per plaintext letter, never reused.
  - The two running-key-plus-transposition ciphers are two-layer: a
    straight-alphabet Running Key encryption and a transposition step
    (either simple periodic — an explicit numeric column order like
    `3,1,4,2` — or ordinary keyword-based columnar), applied in one order or
    the other. Which sub-type the transposition key field means is
    auto-detected: digits/commas -> simple periodic, letters -> columnar
    keyword.
  - Transposition: Periodic reads the plaintext starting at position 0,
    jumping a fixed `interval` letters at a time (wrapping around with
    mod); when that walk closes back on its own starting point — which
    happens before covering every letter whenever the interval and the
    text length share a common factor — the next walk starts at the
    lowest not-yet-visited position, and so on until every letter's been
    read exactly once. This is the "skip cipher" popularly (if
    imprecisely — see below) described as the way to solve Kryptos K3:
    "count off every 192nd letter."
  - Transposition: Inscription+Rotation is Kryptos K3's actual, exact
    mechanism: the plaintext is written into a grid (column by column),
    that grid is rotated 90°/180°/270° clockwise or counterclockwise, the
    rotated grid's letters (again read column by column) are inscribed
    into a second grid of different dimensions, which is itself rotated —
    reading the final grid off (column by column) produces the
    ciphertext. Grid sizes and rotations are independently configurable
    for both stages; K3 itself uses a 42x8 grid rotated 90° clockwise
    (giving 8x42), inscribed into a 14x24 grid, then rotated 90° clockwise
    again (giving 24x14) — verified letter-for-letter against the real K3
    plaintext and ciphertext (see "Notes on cipher fidelity" below).
  - **Solitaire / Chaocipher variants and relatives** (44 types, in
    `js/ciphers_variants.js`; their dropdown labels, key fields and CSV
    "key information" strings match the training data of the classifier
    project they were built for). Each has its own hint text in the UI.
    - *Solitaire family (18):* Beaufort Combination, Subtractive
      Combination, Joker Moves 2 and 3, Joker Moves Swapped, No Count Cut,
      No Triple Cut, Double Count Cut, Top Card Output, Count Up From
      Bottom, Jokers Not Skipped, 26-Card Deck, One Joker, Card Rank
      Keystream, Two-Card Sum, Plaintext Feedback, Ciphertext Feedback (each
      a one-rule change to Solitaire: how the keystream is combined, which
      deck operations run, how the output card is read, the deck's size, or
      feeding plaintext/ciphertext back into the deck), plus Deck
      Substitution (a 28-card deck of A-Z plus two jokers is mixed by one
      Solitaire round before every letter, and the ciphertext is the card
      just below the plaintext letter's card) and Mirdek: No IV (the setup
      uses the first 25 letters of the passphrase's keyed alphabet instead
      of a random IV, and nothing is prepended, so ciphertext and plaintext
      are the same length). All are keyed by a passphrase.
    - *Chaocipher family (21):* Triple Splice, Double Splice with a Moved
      Cut, Ciphertext Wheel Only, Plaintext Wheel Only, Swapped Disk Rules,
      Counter Step, Two Extra Steps, Shifted Extraction, Reverse Splice,
      Alternating Single/Double, Plaintext-Driven Splices, Keyed Splice
      Count, Keyed Rotation, Offset Reading Window, Periodic Reset,
      Move-to-Front Disks (each a one-rule change to Byrne's machine: which
      disk is permuted, how many splices each letter gets and what decides
      that, the rotation, extraction or reinsertion positions, where the
      ciphertext letter is read, a periodic reset, or a move-to-front step
      in place of the splice), plus five compositions: Two Machines in
      Series, Vigenère Then Double Splice, Double Splice Then Vigenère,
      Double Splice Plus Position (a progressive Caesar shift on top), and
      Output-Feedback Keystream (the machine enciphers its own previous
      output from a keyed seed letter, and that stream is added to the
      plaintext). All are keyed by the two disk alphabets (two pairs for
      Two Machines in Series), plus a keyword, number or short list where
      the variant needs one. Vigenère Then Double Splice also takes an
      optional start letter (counted from 0), so that the partial keys the
      kryptos-classifier known-plaintext attack reports as `"at_letter": t`
      can be replayed. With a start letter, the two disk alphabets are the
      machine's state just before letter t, not at letter 0. The machine
      runs from letter t on, and the keyword stays in step with the letter's
      position in the whole message. Letters before t come out as `?`.
      Leaving it blank (or 0) gives the ordinary cipher.
    - *Related machines (5):* RC4 on 26 Letters and Spritz on 26 Letters
      (the stream ciphers' state shrunk to a permutation of 0-25, keyed by a
      passphrase, plus Spritz's odd step w; keystream added mod 26),
      ElsieFour (LC4, Alan Kaminsky's 6x6 hand cipher on the 36 symbols
      `#_23456789A-Z`, keyed by a state grid plus a nonce; its ciphertext
      can contain digits, `#` and `_`), Kryha Stepping Disk (a keyed
      plaintext ring over a mixed cipher disk that turns by a repeating,
      irregular step sequence), and Single Stepping Rotor (a Hebern-style
      one-rotor machine that steps once per letter).
- **Manual encrypt/decrypt mode**: pick a cipher, fill in (or randomize) its
  key, type plaintext or ciphertext, run it.
- **Generation mode**: pick a target *ciphertext* length (default 97,
  matching Kryptos K4's own ciphertext length) and a quantity (supports
  generating thousands at once, chunked so the browser tab stays
  responsive), and the tool will, per row:
  1. Estimate how much plaintext the selected cipher needs to produce a
     ciphertext of that length — 1 letter of plaintext per letter of
     ciphertext for the large majority of ciphers, but e.g. half as much for
     ciphers that fractionate/expand text 1-to-2 (Homophonic, ADFGX,
     ADFGVX), or 25 fewer letters for Mirdek (whose ciphertext always opens
     with a fixed 25-letter IV).
  2. Pick a random corpus file, then a random contiguous run of whole words
     from it whose combined letter count (no spaces) exactly matches that
     estimate, rejecting runs that don't look like normal English (long
     repeated-letter runs or unusually low letter-frequency entropy).
  3. Generate a random, cipher-appropriate key — keywords are drawn from the
     top 80% (by frequency rank) of `english_words__practicalcryptography_percentile_99.txt`.
  4. Encrypt, and check the actual ciphertext length against the target.
     Ciphers whose plaintext:ciphertext length ratio is exact and
     content-independent (the majority, plus Homophonic/ADFGX/ADFGVX's exact
     x2 and Mirdek's exact +25) hit the target exactly on the first or
     second try. Ciphers whose padding depends on the actual letters chosen
     (Playfair's double-letter/odd-length fillers, Hill's block-size
     padding) take a few more tries, adjusting the plaintext length from the
     real measured ciphertext length each time. Either way, the ciphertext
     is **never longer than the target** — steps 2-4 repeat with a shorter
     plaintext estimate whenever a try comes out too long, and the row is
     skipped (and counted in the "N skipped" summary) if no plaintext length
     can reach the target at all (e.g. asking Mirdek, whose ciphertext is
     always 25 letters longer than its plaintext, for a ciphertext under 26
     letters) or an even ratio-2 cipher is asked for an odd target length
     (the closest it can get without exceeding is one letter short).
  5. Add the row to a paginated results table; its "CT Len" column reports
     the actual ciphertext length achieved, so any shortfall from the target
     is visible directly rather than needing to be inferred.
  - A **fixed length / length range** toggle switches step 4's success
    condition: fixed mode targets one exact ciphertext length as above;
    range mode accepts any ciphertext length within a min/max window
    (inclusive), which is useful for ciphers that can't land on an
    arbitrary exact length (e.g. an odd target for a ratio-2 cipher, or
    letting Playfair/Hill's content-dependent padding land anywhere in a
    window instead of chasing one exact number).
- **CSV export** with columns: cipher type label, key information,
  ciphertext, plaintext without spaces, plaintext with spaces.
- **Bulk Generate mode**: the same generation engine and fixed-length/range
  toggle as Generation mode above, but run once per registered cipher type
  instead of just the one selected in the dropdown. Give it a quantity (per
  type) and a target length or range, and it generates that many samples of
  **every** cipher type in turn, downloading each type's own CSV
  automatically as soon as that type finishes (so a run can be interrupted
  or a browser download-permission prompt handled without losing the types
  already done), plus a live per-type table of how many were generated vs.
  skipped. A "Download combined CSV" button becomes available once the
  whole run finishes, for a single file with every cipher type's rows
  together instead of one file per type.
- **Visualizer mode**: pick a cipher, load the built-in sample (or type your
  own plaintext/ciphertext), and hover any letter to see exactly how it maps
  to the other side — which key-table cell, alphabet position, transposition
  column, or Polybius/Playfair/Trifid grid cell produced it — plus a formula
  with the current values filled in. For two-layer ciphers (double columnar
  transposition, ADFGX/ADFGVX, and the two running-key-plus-transposition
  ciphers) it shows both stages and traces a letter's position through both.
  For Chaocipher it draws both disks as an actual rotating-tab diagram,
  redrawn on every hover to the exact wheel arrangement at that step, with
  the tab used for that letter picked out. For Solitaire and Mirdek it draws
  actual playing-card tiles (red/black, with jokers marked) for the deck (or
  the Left/Right/Discard piles), redrawn on every hover to that letter's
  exact state, with a step-by-step breakdown of the joker moves/cuts (or
  counted cut/letter search) that produced it. For Move-to-Front/Move-to-Back
  it draws the full 26-letter alphabet strip, redrawn on every hover to
  exactly how it stood *before* that letter was looked up, with the used
  position highlighted so the front-ward (or back-ward) drift is visible
  letter by letter. For Dynamic Substitution it draws the substitution table
  as two aligned rows (fixed plain A-Z on top, current cipher image below),
  redrawn on every hover to that letter's exact table state, with the
  plaintext letter's column and its confusion-keyword swap partner's column
  both picked out. All 44 Solitaire/Chaocipher variants and relatives have
  their own views, each built from a step-by-step trace of the same code
  `encrypt()` runs: the Chaocipher variants draw both disks at that letter,
  plus strips of the disks after the letter's permutation, with the moved
  letters marked (and the keyword strip, or both machines, for the
  compositions); the Solitaire variants draw the card tiles with every
  joker move and cut listed (plus the feedback cut for the two autokey
  types); RC4/Spritz show the 26-entry state with the swapped and read
  cells marked; ElsieFour shows the 6x6 grid before and after each letter
  (marker, plaintext and ciphertext tiles, and the rotated row and column);
  Kryha and the single rotor show the disk or rotor position at that letter.
  The ElsieFour sample is Kaminsky's own published test vector.

See `js/generator.js`'s `pickForCiphertextLength` / `LENGTH_MODEL` for the
exact per-cipher plaintext:ciphertext ratios and the retry loop that
verifies (and corrects) against the real `encrypt()` output rather than
trusting the ratio blindly.

## Corpora

`corpora/*.txt` holds 273 plaintext sources (~373,000 words total),
normalized to uppercase A-Z letters only, words separated by a single space
(no punctuation, digits, or other symbols):

- **~132 Wikipedia article introductions**, fetched at random via the
  Wikipedia API (`wiki_NNNN_<slug>.txt`).
- **~140 excerpts from 30 public-domain Project Gutenberg ebooks**
  (`gutenberg_<id>_<slug>_NN.txt`), 2-6 excerpts per book sampled evenly
  across its length so a single long novel doesn't dominate the corpus.

Regenerating or extending the corpus:

```bash
python3 scripts/fetch_wikipedia.py --target 100   # fetch more Wikipedia articles
python3 scripts/fetch_gutenberg.py                # fetch/refresh the Gutenberg book list
python3 scripts/build_data.py                      # rebuild js/data/corpora_data.js and dictionary_data.js
```

`build_data.py` also rebuilds `js/data/dictionary_data.js` (the top 80% of
`english_words__practicalcryptography_percentile_99.txt` by frequency rank,
used for random keyword selection) from that source file. Run it after
editing `corpora/` or the dictionary file — `index.html` loads the generated
`js/data/*.js` files, not the raw `.txt` sources, so nothing updates until
you rebuild.

## Code layout

- `js/ciphers.js` — the cipher library: for each cipher, key generation
  (`randomKey`), manual-mode key parsing (`keyFromValues`), `encrypt`,
  `decrypt`, and a `keyInfo` formatter.
- `js/generator.js` — the plaintext-sampling and bulk-generation engine.
- `js/app.js` — UI wiring (cipher/mode selection, manual run, generation
  progress, pagination, CSV export).
- `js/visualizer.js` — the letter-by-letter visualizer: per-cipher adapters
  that reuse ciphers.js's internal helpers (exported on `window.CipherLib`)
  to build the exact same tables/grids/permutations `encrypt()`/`decrypt()`
  use, so highlighting can never drift from the real cipher logic.
- `js/ciphers_variants.js` — the 44 Solitaire/Chaocipher variants and
  relatives, registered into the same `CipherLib.CIPHERS` table (so the
  dropdown, Generate, Bulk Generate and CSV export pick them up
  unchanged). Most are built from two generic machines, `solMachine` (a
  configurable Solitaire deck) and `chaoMachine` (a configurable two-disk
  Chaocipher), whose default settings reproduce Solitaire and Chaocipher
  exactly. Each type also has a `trace()` that runs the same code path as
  `encrypt()` while recording every step, for the visualizer.
- `js/visualizer_variants.js` — the visualizer views for those 44 types,
  drawn from their `trace()` output.
- `js/ciphers_k4like.js` — the 41 K4-like layered schemes (see below).
- `js/ciphers_offset.js` — the 14 position-offset polyalphabetic ciphers (see
  below). Neither family has a visualizer view.
- `js/ciphers_collection.js` — the stage framework and the 100 collection
  types that are hand ciphers, codes, encodings and pipelines;
  `js/ciphers_collection_machines.js` — the 9 machine and byte-level ones
  (Enigma M4, SIGABA, M-209, RC4, XOR, AES, RSA, MD5, Brainfuck). See "Collection
  types". The visualizer shows their key (and stages) but no per-letter view.
- `scripts/test_ciphers_collection.js` — tests for the collection types.
- `scripts/test_ciphers.js` — a Node-based self-test: round-trips every
  cipher, and checks exact-match reference vectors for the Quagmire ciphers
  (against the ACA "Cryptogram" reference examples and the real Kryptos
  K1/K2 ciphertexts), Vigenère, Playfair, Rail Fence, Hill, Running Key I-IV
  (see below), both running-key-plus-transposition ciphers, Transposition:
  Periodic, and Transposition: Inscription+Rotation (hand-worked vectors,
  plus the real Kryptos K3 plaintext/ciphertext for Inscription+Rotation),
  the four Chaocipher variants, Typex (GCHQ CyberChef's own official
  test vector), and the four "looks like Chaocipher" ciphers (hand-worked
  vectors, an independent re-derivation of the Rule 30 truth table, and
  structural checks that random keys actually satisfy the Hull-Dobell/
  Fibonacci-lag-pair properties their design depends on), and the 44
  Solitaire/Chaocipher variants (see "Notes on cipher fidelity"). Run with
  `node scripts/test_ciphers.js`.

## Notes on cipher fidelity

Quagmire I-IV were implemented and verified against the official ACA
("Cryptogram") reference worked examples (`QuagmireI.pdf`-`QuagmireIV.pdf`
from cryptogram.org) plus the real Kryptos K1 and K2 keyword/indicator/
ciphertext triples for Quagmire III — all match exactly (see
`scripts/test_ciphers.js`). Running Key I-IV reuse that same verified
per-letter formula (only the indicator source differs), so they're
cross-checked against those same ACA/Kryptos vectors: for a plaintext no
longer than the indicator word, `indicator[i % len] === indicator[i]` for
every position, so feeding a Running Key variant that same indicator word as
its running key text must reproduce an exact prefix of the matching
Quagmire ciphertext — and it does, exactly. Running Key ACA is checked
against the official ACA worked example (`RunningKey.pdf` from
cryptogram.org) — exact match — plus a check that `generator.js`'s
preceding-text lookup is an exact, contiguous substring of the same corpus
source immediately before the chosen plaintext. Enigma implements the
standard Wehrmacht Enigma I rotor wirings (I-V), reflectors B/C, ring
settings, and the classic double-step anomaly, and is checked against a real
external vector: `scripts/fixtures/enigma_gillogly.{txt,solution}`, the
well-known "Gillogly" M3 test cipher, decrypts to the exact German plaintext
when given the settings an independent Enigma solver (the "colossus"
project) reported for it. Rotors/rings/positions are entered left to right
(the field labels' stated convention, and the convention colossus's own
report uses) — this KAT is in fact what caught a real bug where the code
silently treated array index 0 as the *rightmost* rotor while the label
claimed "left to right"; see `scripts/test_ciphers.js` for the exact
settings translation. No genuine Typex rotor wiring has ever been
declassified, so - like GCHQ's own open-source
[CyberChef](https://github.com/gchq/CyberChef) Typex simulator, which this
implementation is checked against - Typex here uses one of CyberChef's
published example rotor sets rather than real wartime wiring. Typex matches
CyberChef's official "Typex: basic" test vector exactly
(`tests/operations/tests/Typex.mjs` in the CyberChef repository) — the
simplest of its three official Typex tests, run with no keyboard emulation
(CyberChef's other two tests additionally emulate the physical keyboard's
letter-combination shift-in/out encoding of digits, punctuation, and
spaces, which is a keyboard-driven text convention rather than part of the
core cipher, so — consistent with every other cipher in this tool, plain
A-Z in, A-Z out — it's intentionally not reproduced here). Chaocipher's
permutation rule (which position each
disk rotates to the front, and which position gets moved where) was
reverse-engineered by brute-force search against a vector generated by
dcode.gr's Chaocipher tool, then locked in as a permanent KAT in
`scripts/test_ciphers.js` — exact match on both encrypt and decrypt. The
four Chaocipher variants have no external reference (they're original
variations, not historical ciphers), so `scripts/test_ciphers.js`
establishes their correctness by relating each one back to that
already-verified Chaocipher vector instead of an arbitrary locked-in value:
three of the four keep Chaocipher's exact lookup rule and only change how
the disks get permuted *afterward*, so their very first output letter (
computed before either disk has been touched) must equal, and does equal,
real Chaocipher's first output letter on the same starting disks; Adjustable
Cut Point with `cutPosition=13` is mathematically identical to real
Chaocipher end to end and reproduces its full reference ciphertext exactly;
Double Splice is independently cross-checked by hand-driving the exported
`chaoStep` primitive twice per letter rather than by calling its own
`encrypt()` and comparing the result to itself. (An earlier "Cross-Coupled
Wheels" variant design — routing each disk's extracted letter into the
*other* disk's splice point — was dropped after round-trip testing caught a
real bug in it: since both disks are independent permutations of the same
26 letters, moving a letter's value from one disk directly into the other
creates a duplicate there and silently drops a different letter, corrupting
the disk after enough letters. Double Splice replaced it precisely because
it can't have that class of bug — it only ever rearranges each disk using
its own existing letters.)
Solitaire is checked against all three official worked examples on
[schneier.com/academic/solitaire](https://www.schneier.com/academic/solitaire/)
(an unkeyed deck, and two passphrase-keyed examples) plus that page's own
"DONOTUSEPC" worked arithmetic example — all match exactly, including the
raw (pre-mod-26) keystream card values Schneier's page lists for the unkeyed
case. Mirdek is checked against the complete worked example at
[ciphergoth.org/crypto/mirdek/example.html](https://www.ciphergoth.org/crypto/mirdek/example.html),
which lays out every intermediate pile state for a full initialisation +
9-letter keying + 26-card mixing + 10-letter encryption run; this
implementation reproduces every one of those intermediate states exactly,
not just the final ciphertext (building it against that page's line-by-line
trace is in fact how a real bug in the mixing phase's final pile-swap was
caught and fixed). Move-to-Front and Move-to-Back substitution are not
historically-attested named ciphers with a canonical published reference —
they're a straightforward implementation of the classic "move-to-front"
self-organizing-list transform (well known from data compression, e.g.
Burrows-Wheeler-based compressors) repurposed as a cipher. Correctness is
checked against a small hand-worked vector chosen so the arithmetic is easy
to verify by hand: keyword `ABC` (which keys to a plain, unshifted A-Z
starting alphabet) encrypting `BANANA`, independently derived twice for both
MTF and MTB and locked in as a permanent KAT in `scripts/test_ciphers.js`.
Dynamic Substitution implements the mechanism described in Terry Ritter's
peer-reviewed paper, "Substitution Cipher with Pseudo-Random Shuffling: The
Dynamic Substitution Combiner," *Cryptologia* 14(4): 289-303 (1990) (full
text at [ciphersbyritter.com/ARTS/DYNSUB2.HTM](http://www.ciphersbyritter.com/ARTS/DYNSUB2.HTM)) —
specifically its core table-and-inverse exchange rule (the paper's own
worked example uses a true random number generator for the exchange index,
which this offline tool replaces with a second, independently-keyed
confusion stream so the same two keywords always reproduce the same
ciphertext). Correctness is checked the same way as MTF/MTB: a hand-worked
vector with both keywords set to `ABC` (`BANANA` -> `BBNACA`), independently
cross-checked against a throwaway script before being locked in as a
permanent KAT in `scripts/test_ciphers.js`, plus a longer round-trip check
with independent, differently-sized keywords to confirm the confusion
keyword's cycling wraps correctly.

Transposition: Inscription+Rotation was reverse-engineered directly from the
real Kryptos K3 plaintext/ciphertext: a brute-force search over grid fill/read
order (row- vs. column-major), rotation direction, and grid dimensions found
that filling and reading every grid column-major, with a 42x8 grid rotated
90° clockwise, inscribed into a 14x24 grid, then rotated 90° clockwise again,
reproduces the real 336-letter K3 ciphertext from the real K3 plaintext
exactly — and decrypts it back exactly — which is now a permanent KAT in
`scripts/test_ciphers.js`. Transposition: Periodic (the "skip cipher" widely
described online as "count off every 192nd letter" to solve K3) is a real,
independently useful interval-transposition technique in its own right, and
is checked with hand-worked vectors, but it is *not* a literal
reconstruction of K3: an exhaustive search (every interval 1-335 combined
with every starting offset 0-335, plus the equivalent "counting-out"/
Josephus formulation) found no parameterization of it that reproduces the
real K3 ciphertext letter-for-letter. The "192nd letter" description appears
to be a widely-repeated approximate/folk description of the
Inscription+Rotation mechanism above (336 = 42x8 = 14x24, and 4x48 = 192
connects to those same grid dimensions) rather than an independently exact
algorithm.

The four "looks like Chaocipher" ciphers each reduce, once their own
keystream is produced, to the same already-verified Running Key addition, so
`scripts/test_ciphers.js` focuses on verifying each keystream itself:
Transcendental Running Key against hand-computed values from pi/e's
well-known leading digits (e.g. pi's 3.14159265358979... gives keystream
`FPHAB` from offset 0); Linear Congruential Keystream against a hand-worked
small example, plus a structural check that `randomKey()` always chooses
Hull-Dobell-satisfying parameters (so its claim of full period - no
detectable period for any practical message - actually holds, not just
usually); Lagged Fibonacci Autokey against a hand-worked example using the
literal (1,2) Fibonacci recurrence; and Cellular Automaton Running Key
against Rule 30's canonical 8-row truth table, independently re-derived
rather than just trusted, plus a locked-in vector. Pi and e's precomputed
digit expansions (`js/data/transcendental_digits.js`, ~10,000 digits each)
were fetched from public digit dumps on GitHub and cross-checked against
each constant's well-known leading digits before being embedded. As an
informal sanity check (not a permanent automated test, since exact values
have natural sample-to-sample variance): encrypting the same ~2,500-letter
sample text with each of these four ciphers, real Chaocipher, and a random
key gave Index of Coincidence values of 0.038-0.046 - close to the
flat/random target of 1/26 ≈ 0.0385, and far from typical English
monoalphabetic-substitution ciphertext's ~0.066-0.068 - concretely bearing
out the "lands in the same equivalence class" premise these four ciphers
were built on.

The 44 Solitaire/Chaocipher variants and relatives (`js/ciphers_variants.js`)
are checked in `scripts/test_ciphers.js` as follows. ElsieFour matches the
test vector in Kaminsky's paper (Appendix A) exactly, and a 35-symbol state
is rejected. The two generic machines are pinned to the real ciphers:
`solMachine` with default settings reproduces Solitaire (including
Schneier's published sample, `SOLITAIREX` keyed by `CRYPTONOMICON` gives
`KIRAKSFJAN`), and `chaoMachine` reproduces Chaocipher (and, with two
permutations per letter, Double Splice). Eighteen identities tie the
variants to ciphers that are already verified, on real plaintexts: keys
that undo a variant's change must give back its parent (Moved Cut at 13 =
Double Splice, Keyed Splice Count 1 / 2 = Chaocipher / Double Splice,
reading offset 0 = Chaocipher, keyword `A` = Double Splice for both
Vigenère compositions, and so on), and each composition must equal its
parts run one after the other (for example Two Machines in Series =
Chaocipher run twice, and Mirdek: No IV = Mirdek with that IV, minus its
first 25 letters). Hand-worked vectors cover the single rotor (Enigma rotor
I wiring from position 0 enciphers `AAA` as `EJK`), Kryha (steps 2,5 from
offset 3 give `DFKM`), and the output-feedback keystream, and Spritz
rejects steps w that share a factor with 26 (13, 2, 0 and 26). Every type
is also checked for a round trip on random keys, `trace()` output equal to
`encrypt()` output, the visualizer sample round trip, the "key information"
format, rejection of malformed keys, and a Bulk Generate run. Separately (a
one-off check, not part of the test script), these 44 types were compared
with the generator they were ported from, in a classifier-training
project: over 6,600 messages, all 44 gave identical ciphertext,
decryption, labels and key information.

## K4-like layered schemes

41 further cipher types, in `js/ciphers_k4like.js`, all labelled **K4-like: ...** in the cipher list. Each is a pipeline of one to three
same-length, letters-to-letters steps (a repeating key, a grid autokey, a progressive key, a grid route, a 2x2 Hill step on vertical pairs ...).
They were kept because their test ciphers show the ciphertext features of Kryptos K4 (doubled letters aligned in rows of 7, repeats at lag 7,
repeated vertical bigrams at width 21, flat letter counts) clearly more often than random text does.

- **substitution + columns**
  - `k4l_vig_columns_read` - Repeating Key Then Read Down Columns: A repeating key as long as the grid is wide, then the grid (filled in rows) is read off down its columns.
  - `k4l_vig_columnar` - Repeating Key Then Columnar Transposition: A repeating key, then a keyword columnar transposition with as many columns as the key has letters.
  - `k4l_vig_columns_write` - Repeating Key Then Written Down Columns: A repeating key as long as the grid is wide, then the result is written down the columns of the grid and read off in rows.
  - `k4l_columns_vhill` - Written Down Columns Then Hill on Vertical Pairs: The message is written down the columns of a grid and read in rows, then a 2x2 Hill matrix is applied to vertical pairs.
  - `k4l_columns_row_step` - Written Down Columns Then Key Stepped Each Row: The message is written down the columns of a grid and read in rows, then a repeating key as long as the grid is wide is applied, advancing by a fixed step after every row.
  - `k4l_columns_pt_autokey` - Written Down Columns Then Plaintext Grid Autokey: The message is written down the columns of a grid and read in rows, then each letter is keyed by the (rewritten) plaintext letter one row up.
  - `k4l_vslide_columns` - Slidefair on Vertical Pairs Then Written Down Columns: Slidefair on vertical pairs of the grid, then the result is written down the columns and read in rows.
- **grid feedback**
  - `k4l_grid_autokey_2d` - Two-Way Grid Autokey: Grid autokey in which one chosen column is keyed by the ciphertext letter to its left instead of the one above. Doubled letters then start in the column before it, and repeats at the grid width come from the other columns.
  - `k4l_chain_route` - Chained Letters Written Down Columns: Each letter is keyed by the ciphertext letter before it (primer of one letter), and the result is written down the columns of a grid and read off in rows.
  - `k4l_ct_autokey` - Grid Autokey (Ciphertext Above): The message is written in rows as wide as the primer; the primer keys the first row and every later letter is keyed by the ciphertext letter directly above it. Ciphertext repeats at a lag of the grid width are as common as the first letter of the alphabet is in the plaintext.
  - `k4l_chain_route_vig` - Chained Letters Down Columns Then Repeating Key: Chained letters written down the columns of a grid and read in rows, then a repeating key as long as the grid is wide.
  - `k4l_ct_autokey_vig` - Grid Autokey Then Repeating Key: Grid autokey (each letter keyed by the ciphertext letter above), then a repeating key as long as the grid is wide. The second step leaves the repeats at that lag in place.
  - `k4l_grid_autokey_2d_vig` - Two-Way Grid Autokey Then Repeating Key: Two-way grid autokey, then a repeating key as long as the grid is wide.
  - `k4l_chain` - Chained Letters: Each letter is keyed by the ciphertext letter before it; the primer is a single letter.
  - `k4l_pt_autokey_vig` - Plaintext Grid Autokey Then Repeating Key: Each letter is keyed by the plaintext letter one grid row up, then a repeating key as long as the grid is wide is applied.
  - `k4l_chain_row_step` - Chained Letters Then Key Stepped Each Row: Chained letters (each keyed by the ciphertext letter before it), then a repeating key as long as the grid is wide that advances by a fixed step after every row.
  - `k4l_chain_colwrite_vig` - Chained Letters Down Keyed Columns Then Repeating Key: Chained letters, written down the columns of a grid taken in keyword order and read off in rows, then a repeating key as long as the grid is wide.
  - `k4l_chain_row_step_columns` - Chained Letters, Key Stepped Each Row, Written Down Columns: Chained letters, then every grid row is shifted by a fixed step more than the row before, then the result is written down the columns of the grid and read off in rows.
  - `k4l_pt_fib_autokey_vig` - Two-Row Plaintext Grid Autokey Then Repeating Key: Each letter is keyed by the sum of the plaintext letters one and two grid rows up (the first rows by the primer), then a repeating key as long as the grid is wide.
  - `k4l_pt_autokey_2d_vig` - Two-Way Plaintext Grid Autokey Then Repeating Key: Each letter is keyed by the plaintext letter one grid row up, except one chosen column keyed by the plaintext letter to its left; then a repeating key as long as the grid is wide.
  - `k4l_pt_autokey_cols_read` - Plaintext Grid Autokey Then Read Down Columns: Each letter is keyed by the plaintext letter one grid row up, then the grid (filled in rows) is read off down its columns.
  - `k4l_chain_route_row_step` - Chained Letters Down Columns Then Key Stepped Each Row: Chained letters written down the columns of a grid and read in rows, then every row is shifted by a fixed step more than the row before.
  - `k4l_pt_autokey_2d_cols_read` - Two-Way Plaintext Grid Autokey Then Read Down Columns: Each letter is keyed by the plaintext letter one grid row up, except one column keyed by the plaintext letter to its left; then the grid is read off down its columns.
  - `k4l_pt_autokey_columns` - Plaintext Grid Autokey Then Written Down Columns: Each letter is keyed by the plaintext letter one grid row up, then the result is written down the columns of the grid and read off in rows.
  - `k4l_pt_fib_autokey_cols_read` - Two-Row Plaintext Grid Autokey Then Read Down Columns: Each letter is keyed by the sum of the plaintext letters one and two grid rows up, then the grid (filled in rows) is read off down its columns.
- **route + substitution**
  - `k4l_route_ct_autokey` - Grid Route Then Grid Autokey: A grid route transposition, then grid autokey.
  - `k4l_q3_route` - Quagmire III Then Grid Route: A keyed-alphabet repeating key, then a grid route transposition.
- **fractionation**
  - `k4l_frac_ct_autokey` - 2x13 Fractionation Then Grid Autokey: 2x13 fractionation along the rows, then grid autokey.
- **stateful + mask**
  - `k4l_mtb_row_step` - Move-to-Back Then Key Stepped Each Row: Move-to-Back substitution, then a repeating key as long as the grid is wide that advances by a fixed step after every row.
  - `k4l_mtf_vig` - Move-to-Front Then Repeating Key: Move-to-Front substitution, then a repeating key as long as the grid is wide.
  - `k4l_mtb_row_step_columns` - Move-to-Back, Key Stepped Each Row, Written Down Columns: Move-to-Back substitution, then every grid row is shifted by a fixed step more than the row before, then the result is written down the columns and read off in rows.
  - `k4l_mtf_vig_cols_read` - Move-to-Front, Repeating Key, Read Down Columns: Move-to-Front substitution, then a repeating key as long as the grid is wide, then the grid (filled in rows) is read off down its columns.
  - `k4l_colmtf_vig_cols_read` - Column Move-to-Front, Repeating Key, Read Down Columns: Each grid column keeps its own move-to-front alphabet; then a repeating key as long as the grid is wide; then the grid is read off down its columns.
  - `k4l_mtf_vig_columns` - Move-to-Front, Repeating Key, Written Down Columns: Move-to-Front substitution, then a repeating key as long as the grid is wide, then the result is written down the columns of the grid and read off in rows.
- **self-masking key**
  - `k4l_interrupted_key` - Interrupted Repeating Key: A repeating key that restarts from its first letter after every occurrence of a chosen letter in the plaintext or in the ciphertext.
- **vertical digraphs**
  - `k4l_vslidegap_cols_read` - Slidefair on Letters Rows Apart Then Read Down Columns: Slidefair on pairs of letters two or three grid rows apart, then the grid (filled in rows) is read off down its columns.
  - `k4l_vslide_colwrite` - Slidefair on Vertical Pairs Then Down Keyed Columns: Slidefair on vertical pairs of the grid, then the result is written down the columns of the grid in keyword order and read off in rows.
  - `k4l_vslidegap_columns` - Slidefair on Letters Rows Apart Then Written Down Columns: Slidefair on pairs of letters two or three grid rows apart (one key letter per column), then the result is written down the columns of the grid and read off in rows.
  - `k4l_hslide_columns` - Slidefair on Neighbouring Letters Then Written Down Columns: Slidefair on neighbouring letters (letters 1-2, 3-4, ... with one keyword letter per pair), then the result is written down the columns of a grid and read off in rows.
  - `k4l_hslide_cols_read` - Slidefair on Neighbouring Letters Then Read Down Columns: Slidefair on neighbouring letters (one keyword letter per pair), then the grid (filled in rows) is read off down its columns.
  - `k4l_vslide_cols_read` - Slidefair on Vertical Pairs Then Read Down Columns: Slidefair on vertical pairs of the grid, then the grid (filled in rows) is read off down its columns.

Notes:

- Manual mode shows one group of fields per step ("Step 1 (...)", "Step 2 (...)").
- Text fields of a running-key step accept sculpture presets instead of a typed key: `@K1PT`, `@K2PT`, `@K3PT`, `@K123PT`, `@K1CT`, `@K2CT`, `@K3CT`,
  `@K123CT`, `@TABLEAU`, `@TABLEAUCOLS`, `@MORSE`, `@KA`, optionally with a start offset (`@K3PT:120`).
- Random keys are generic (dictionary words, random widths 5-9). `randomKey({ theme: true })` draws Kryptos keys instead: width 7, keywords and
  alphabets from the sculpture.
- The library defines more schemes than it registers; the rest are reachable as `CipherLib.k4like.byId[id]`, and setting `ONLY = null` at the
  end of the file registers all of them.
- Tests: `node scripts/test_ciphers_k4like.js`.
## Position-offset polyalphabetic ciphers

14 further cipher types, in `js/ciphers_offset.js`, all labelled **Position Offset: ...**. Each is a periodic polyalphabetic
cipher whose every letter is also shifted by an amount that depends only on its position:

    O(n) = sum of c * (n mod m) over the offset's terms,   n = i + origin   (i = 0, 1, 2, ...)

The offset is written as a string of terms: `+5-12` is O(n) = (n mod 5) − (n mod 12), and `+2*7` is 2·(n mod 7). The form also
accepts `i mod 5 - i mod 12`. **Origin** is the n of the first letter (1: the first letter is n = 1).

Where the offset is added (all on the straight A–Z alphabet, except the key shift):

| Placement | Meaning |
|---|---|
| ciphertext letter | C = base(P) + O(n) |
| plaintext letter | C = base(P + O(n)) |
| key shift | the cipher alphabet slides by the indicator's shift plus O(n): C = A_C[A_P⁻¹[P] + s + O(n)] (Porta: the key letter moves by O(n)) |

Placements that act on a straight alphabet give the same cipher (Vigenère: all three; Quagmire I: ciphertext letter = key
shift; Quagmire II: plaintext letter = key shift; Beaufort and Autokey: the offset only moves the key), so each distinct cipher
is registered once:

| id | Base cipher | Offset on |
|---|---|---|
| `poff_vigenere` | Vigenère | (any: all the same) |
| `poff_beaufort` | Beaufort (C = K − P + O) | (any) |
| `poff_porta` | Porta | key letter |
| `poff_autokey` | Autokey | (any) |
| `poff_quagmire1`, `poff_quagmire1_pt` | Quagmire I | ciphertext letter (= key shift); plaintext letter |
| `poff_quagmire2`, `poff_quagmire2_key` | Quagmire II | ciphertext letter; key shift (= plaintext letter) |
| `poff_quagmire3`, `poff_quagmire3_pt`, `poff_quagmire3_key` | Quagmire III | ciphertext letter; plaintext letter; key shift |
| `poff_quagmire4`, `poff_quagmire4_pt`, `poff_quagmire4_key` | Quagmire IV | ciphertext letter; plaintext letter; key shift |

Quagmire I–IV follow `js/ciphers.js` (the ACA convention: Quagmire I has the keyed alphabet on the plaintext side). A
cipher keyed on the ciphertext side is therefore Quagmire II here, which is also Quagmire I used in the decrypt direction:
the reference vector in `scripts/test_ciphers_offset.js` is Quagmire II, keyword `GIRASOL`, indicator `XGOWH`, offset `+5-12`,
origin 1, on the ciphertext letter, and its plaintext is the Quagmire I encryption of the ciphertext with the offset removed.

Random keys: the base cipher's own (dictionary words), and an offset of 1–3 terms with distinct moduli 2–20, signs ±1, origin
0 or 1. At least one modulus does not divide the key period: on a straight alphabet such a term would only change the
keyword. `randomKey({ theme: true })` takes the keywords, indicators and alphabets from the Kryptos sculpture.

Tests: `node scripts/test_ciphers_offset.js` (round trips, form values, the reference vector, hand-worked vectors, the
placement identities above, every type with no offset terms equal to its base cipher, and a Bulk Generate run).

## Collection types

117 further cipher types, in `js/ciphers_collection.js` and `js/ciphers_collection_machines.js`, ids `coll_*`. They are the cipher
and code types found in the misc-crypto-mysteries collection (solved entries, and the types its unsolved attempts tested) that
this generator did not have. The survey that produced the list, with links to every collection entry of each type, is
`collection-cipher-types/index.html` in that repository.

**Stages.** Each mechanism is written once as a *stage* (form fields, random key, key parser, key-info text, `enc`, `dec`), then
registered on its own or chained into a composite. A stage declares what it accepts and emits: `letters` (A-Z), `words` (A-Z
with word breaks), `text` (any string), or `any` (a pure transposition: same kind out as in). In a composite, a letters-only,
length-preserving stage that follows a `words` or `text` stage is applied to the letters in place, leaving spaces, digits and
symbols where they are, which is how the collection's layered puzzles apply Caesar or Quagmire to text that already has word
breaks. Existing generator ciphers can be stages too (`fromCipher('vigenere')`). Composite form fields are named
`s1_shift`, `s2_keyword`, ... and labelled "Step 1 (Caesar): ...".

**Descriptor extras** used by the page and generator: `wordAware` (the generator passes the plaintext with its word breaks),
`normalizePlaintext` / `normalizeCiphertext` (manual mode and visualizer use these instead of A-Z-only cleaning, so digits,
Morse, glyphs and Base64 survive), `lengthModel` (first guess of ciphertext characters per plaintext letter), `collectionTypes`
(the survey's type slugs), `rtNorm` (what decryption returns for a plaintext: I/J merged, padding, word breaks the code cannot
keep), and `stages` for composites.

**Generator changes** made for these types: word-aware ciphers get the plaintext with spaces; `pickForCiphertextLength` now
corrects its plaintext-length guess by the measured characters per letter (binary sent in Morse is about 51 per letter, so a
correction in ciphertext characters overshot); and plaintext picks under 10 letters pass the English-likeness filter on a bar
of 0.8·log2(n) bits (before, no pick under ~10 letters could pass, and those short picks are what high-expansion types need
for a 60-400 character ciphertext). Lengths of 10 letters and up are filtered exactly as before.

| Group | Types |
|---|---|
| Substitution | Caesar Shift, Atbash, Affine, Keyword Substitution, ROT47, Homophonic (cyclic homophones, Z408 style), Spanish Strip Cipher (sliding-strip homophonic), Two-Line Pair Cipher (vowel/consonant rings), Nomenclator, Syllable Substitution, Vowel Cipher, Code-Point Shift |
| Symbols, transcribed | Pigpen (cell-shape characters), Symbol Alphabet (glyph tokens: random symbols, look-alike characters, or a pasted A=tok table), Symbol Alphabet with Two Variants per Letter (two glyphs per letter used in turn or at random, i.e. homophonic with two homophones each; from the r/codes 1yvt8kq videogame constellation code), Symbol Alphabet with Decorated Homophones (frequency-scaled glyph counts, E 6 down to 1 for rare letters, each a letter-like base shape with a dot, circumflex, underline or diaeresis; from the r/Decoders 1yt4yln Christmas-present safe riddle), Upside-Down Letters, Script Transliteration (Greek, Cyrillic, runes), Wingdings Font, Fancy-Text Unicode Font (Yi syllables, math bold / script / fraktur / double-struck, circled, fullwidth, small capitals; optional zalgo marks), Braille, Flag Semaphore (arrows), Seven-Segment Display Code (calculator-display letters as dCode segment bitmasks a=1 ... g=64, hex or segment letters; common display letters, the Ukaliq conscript's a-z, or 26 seed-picked random patterns; from the r/codes 1g2j6zc Seattle sticker) |
| Letters to numbers | A1Z26 (five layouts incl. 0 = word break, keyed alphabet, any first number), Polybius Square (5x5 / 6x6), Tap Code, Nihilist, Straddling Checkerboard, Phone Keypad (multi-tap; key + position), Pocket-Bell Pager Code (Japanese pager, A=16 ... Z=66), Keyboard Shift, Keyboard Coordinates, JIS Kana Keyboard (A=ち ... Z=つ), Base-N Letter Code (ternary, DNA, keyword digits ...), Words as Base-27 Numbers, Letter x Position |
| Codes | Book Cipher (Beale style, key text from the corpora), Greek-Lettered Book Cipher (Homeric citation: book letter Α-Ω + word number, tokens joined by / and \|), One-Part Code (alphabetical 5-figure code book) |
| Encodings | Morse, Bacon (24/26), ASCII Binary / Octal / Decimal / Hex, Code Points in Base N (unpadded Unicode code points in base 2/8/10/16), Roman Numeral Character Codes, Base64 (custom alphabets), Base32, Baudot (ITA2), Permuted Additive (bytes, hex) |
| Polyalphabetic and progressive | Alberti Disk, Gronsfeld, Keyed Gronsfeld (cipher wheel), Variant Beaufort, Progressive Caesar (Trithemius), Fibonacci Shift, Word-Length Caesar, One-Time Pad, Delta (difference), Iterated Neighbour Sum, Keyed S-box Autokey (printable ASCII) |
| Polygraphic and fractionating | Two-Square, Four-Square, Homophonic Playfair (6x6 / 7x7 / 8x8 square holding the 26 letters plus glyph cells that are extra homophones of common letters, so one plaintext bigram has several ciphertext bigrams; from r/codes 1oj9v8i, u/5th_street's "New type of encryption"), Fractionated Morse |
| Transposition | Route (7 routes), Diagonal (Z340 knight-move), Turning Grille, Raster Grille (RS44 style), AMSCO, Cadenus, Reversed Text, Reversed Words, Faro Shuffle, Adjacent Pair Swap, Josephus, Per-Word Columnar |
| Concealment | Null Cipher (every n-th letter), Null Cipher (cover words / acrostic), Dummy (Null) Groups (filler groups at agreed group numbers), A1Z26 Length-Key Grid (a 1/2-digit length row cuts a run-together A1Z26 row hidden among decoy digit rows, π and e included: r/codes 8y1ffl), Bacon in Letter Case |
| Machines and modern | Enigma M4, SIGABA (CSP-889 / CSP-2900), Hagelin M-209, RC4, Repeating-Key XOR, AES-256-CBC (OpenSSL / CryptoJS passphrase format), Textbook RSA, MD5 per Word, Brainfuck Program |
| Z340 style | Cyclic homophonic + knight-move transposition of the 2-digit symbols |
| Composites (23) | Caesar → Base64; Base64 → Caesar; Caesar → ASCII Hex; Caesar → Binary → Morse; Binary → Morse; Base64 → Scytale; Nihilist → Morse; Caesar → A1Z26 → ROT18 → Base64; Base64 → Rail Fence; Reversed → ROT47 → Hex; Base64 → Reversed → Hex; Caesar → Vigenère; Vigenère → Hex; Straddling Checkerboard → digit One-Time Pad; Quagmire II → Reversed Words → Per-Word Columnar → Bacon in Letter Case; Reversed Words → Per-Word Columnar; Morse → Route; Caesar → Null Cipher; A1Z26 → Reversed; Reversed Words → A1Z26; ASCII Binary → Run Lengths; Keyword Substitution → Columnar Transposition → Dummy Groups (the "mixture of substitution and transposition" of the film *Sebastian*, 1968); Morse → Roman Numeral Codes → Keyboard Shift → Upside-Down Text (whole text turned 180°, spaces kept, turned K as ⋊ or ꓘ: the outer layers of r/Decoders 1yu0ac3) |

Very visual systems (pigpen, home-made glyph alphabets, semaphore, upside-down text) are generated as *transcriptions*: one
Unicode token per symbol, separated by spaces, the way the collection transcribes them, not as images.

**Fidelity** (all in `scripts/test_ciphers_collection.js`): MD5 against RFC 1321 vectors; AES against FIPS-197 (AES-128 and
AES-256) and against `openssl enc -aes-256-cbc -md md5` output (decrypting it, and reproducing it byte for byte with the same
salt); RC4 against the "Key"/"Plaintext" and "Wiki"/"pedia" vectors; repeating-key XOR against the "ICE" vector; Enigma M4
with Beta (or Gamma) at A, ring 1, and the thin B (or C) reflector equal to `js/ciphers.js`'s Enigma I with reflector B (or C),
over 40 random settings; SIGABA decrypting and re-encrypting the MysteryTwister C3 CSP-889 challenge with its recovered key
(the simulator is a port of the one in misc-crypto-mysteries `sigaba-csp-889-part-3/work/sigaba.js`); M-209 against the
three key lists in the tests of Brian Neal's `m209` Python package (github.com/gremmie/m209: the AA, YL and FM lists, 26 A's
from AAAAAA), which it follows (wheels, guide offsets 15-10, C = k - 1 - P, space = Z); hand-worked vectors
for Caesar, Atbash, ROT47, Affine (5, 8), the fancy-text Yi font (WHARKS = ꅐꁝꋬꋪꀘꇙ, nautc "Fancy style 28"), A1Z26, Polybius, Morse, Base64, Base32, hex, binary, tap code, the vowel cipher,
Bacon 24/26, multi-tap, Braille, RSA (n = 3233, e = 17), a Brainfuck interpreter run, the two-line pair cipher's worked
examples (from misc-crypto-mysteries `inherited-grandfather-cipher`), the Spanish strip cipher's table and strip layout, and the r/codes 8y1ffl length-key grid exactly as posted (row 3 cuts row 9 into CONGRATS). Every type is also round-tripped
with random keys at several lengths, through its form values and its ciphertext normaliser, and run through Bulk Generate
(60-408 characters).

Not added (they are in the survey, with the reason): image and audio steganography, file formats, QR codes and barcodes,
visual cryptography, paper folding, invented scripts and phonetic alphabets, shorthand, foreign-language text, gibberish
and decorative "ciphers", secret sharing, lossy letter dropping, one puzzle's own pointer or grid-walk rules, and
unsolved systems whose algorithm is unknown. Malbolge
is represented by Brainfuck, and DES/Blowfish/XXTEA by AES and RC4.

Tests: `node scripts/test_ciphers_collection.js`.
