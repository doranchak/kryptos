// ============================================================================
// Visualizer adapters for the Solitaire / Chaocipher variant family
// (js/ciphers_variants.js). Same adapter interface as js/visualizer.js:
//   { build(pt, ct, key) -> state, renderKeyPanel(container, state),
//     formulaTemplate, hoverPt(state, i), hoverCt(state, j) }
// Every adapter draws from the cipher's own trace(pt, key), which runs the
// same code path as encrypt(), so what is shown is what the cipher did.
// A letter's hover redraws the machine as it stood for that letter, as the
// Chaocipher and Solitaire adapters in js/visualizer.js do.
// ============================================================================

(function (global) {
  'use strict';

  const CL = global.CipherLib;
  const VIZ = global.CipherVisualizer;
  if (!CL || !VIZ || typeof document === 'undefined') return;
  const { CIPHERS, ALPHABET, letterNum, numLetter, mod } = CL;
  const { ADAPTERS, SAMPLES } = VIZ;

  // ---------------------------------------------------------------------
  // DOM helpers (same conventions and CSS classes as js/visualizer.js)
  // ---------------------------------------------------------------------
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function cell(text, cls) { return el('span', 'viz-cell' + (cls ? ' ' + cls : ''), String(text)); }
  // marks: {index: 'hl' | 'hl-soft' | 'hl-mark' (space-separated if several)}
  function stripRow(host, label, items, marks, itemCls) {
    const row = el('div', 'viz-strip-row');
    if (label != null) row.appendChild(el('span', 'viz-strip-row-label', label));
    items.forEach((x, i) => row.appendChild(cell(x, [itemCls, marks && marks[i]].filter(Boolean).join(' '))));
    host.appendChild(row);
  }
  function addCls(marks, k, cls) { marks[k] = marks[k] ? marks[k] + ' ' + cls : cls; }
  function caption(host, text) { host.appendChild(el('div', 'viz-card-row-label', text)); }
  function linked(isPt, idx, current) {
    const info = { current };
    if (isPt) info.ct = [idx]; else info.pt = [idx];
    return info;
  }
  function tracedBuild(def) { return (pt, ct, key) => ({ pt, ct, key, tr: def.trace(pt, key) }); }

  // A rotating disk: 26 letter tabs, index 0 at the tick mark (the zenith),
  // clockwise. marks: {index: 'hl' | 'soft'}.
  const SVG_NS = 'http://www.w3.org/2000/svg';
  function svgEl(tag, attrs) {
    const e = document.createElementNS(SVG_NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }
  function renderDisk(host, letters, marks) {
    host.innerHTML = '';
    const size = 240, cx = 120, cy = 120, R = 92, r = 13;
    const svg = svgEl('svg', { viewBox: `0 0 ${size} ${size}`, class: 'viz-chao-disk-svg' });
    svg.appendChild(svgEl('circle', { cx, cy, r: R + r + 5, class: 'viz-chao-disk-ring' }));
    const zAngle = -Math.PI / 2;
    svg.appendChild(svgEl('line', {
      x1: cx + (R - r) * Math.cos(zAngle), y1: cy + (R - r) * Math.sin(zAngle),
      x2: cx + (R + r + 15) * Math.cos(zAngle), y2: cy + (R + r + 15) * Math.sin(zAngle),
      class: 'viz-chao-disk-tick',
    }));
    letters.forEach((ch, k) => {
      const angle = zAngle + k * (2 * Math.PI / letters.length);
      const x = cx + R * Math.cos(angle), y = cy + R * Math.sin(angle);
      const g = svgEl('g', { class: 'viz-chao-tab' + (marks[k] ? ' ' + marks[k] : '') + (k === 0 ? ' zero' : '') });
      g.appendChild(svgEl('circle', { cx: x, cy: y, r }));
      const t = svgEl('text', { x, y: y + 1, 'text-anchor': 'middle', 'dominant-baseline': 'central' });
      t.textContent = ch;
      g.appendChild(t);
      svg.appendChild(g);
    });
    host.appendChild(svg);
  }

  // ---------------------------------------------------------------------
  // Chaocipher family (single machines and the compositions). The trace
  // gives one or two machines (each a list of per-letter disk states) plus
  // per-letter text lines.
  // ---------------------------------------------------------------------
  function chaoAdapter(def) {
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        state.hosts = state.tr.machines.map((m) => {
          const tag = m.label ? `${m.label}: ` : '';
          container.appendChild(el('div', 'viz-subheading', `${tag}disks when this letter is enciphered`));
          const wrap = el('div', 'viz-chao-disks');
          const disk = (label) => {
            const col = el('div', 'viz-chao-disk');
            col.appendChild(el('div', 'viz-chao-disk-label', label));
            const host = el('div', 'viz-chao-disk-host');
            col.appendChild(host);
            wrap.appendChild(col);
            return host;
          };
          const leftHost = disk('Left disk (ciphertext alphabet)');
          const rightHost = disk('Right disk (plaintext alphabet)');
          container.appendChild(wrap);
          container.appendChild(el('div', 'viz-subheading', `${tag}disks after this letter's permutation`));
          const afterHost = el('div');
          container.appendChild(afterHost);
          return { leftHost, rightHost, afterHost };
        });
        if (state.tr.keyword) {
          container.appendChild(el('div', 'viz-subheading', 'Vigenère keyword (repeats)'));
          state.kwHost = el('div');
          container.appendChild(state.kwHost);
        }
        container.appendChild(el('p', 'viz-note',
          'Each disk shows its 26-letter arrangement, index 0 at the tick mark (the zenith), going clockwise. ' +
          'Hover a letter to see the disks as they stood when it was enciphered: the solid tab on the right disk ' +
          'is where the letter was found, the solid tab on the left disk is what was read off; dashed tabs are ' +
          'the letters this step\'s permutation moves. The strips show both disks after the permutation, with ' +
          'the moved letters marked.'));
        drawChao(state, -1);
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { drawChao(state, idx); return linked(true, idx, state.tr.steps[idx].lines.join('\n')); },
      hoverCt(state, idx) { drawChao(state, idx); return linked(false, idx, state.tr.steps[idx].lines.join('\n')); },
    };
  }
  function drawChao(state, idx) {
    state.tr.machines.forEach((m, mi) => {
      const h = state.hosts[mi];
      h.afterHost.innerHTML = '';
      if (idx < 0) {
        const first = m.steps[0];
        renderDisk(h.leftHost, first ? first.left : [], {});
        renderDisk(h.rightHost, first ? first.right : [], {});
        h.afterHost.appendChild(el('p', 'viz-note', 'Hover (or tap) a letter.'));
        return;
      }
      const st = m.steps[idx];
      const before = (letters, moved, marks) => {
        letters.forEach((ch, k) => { if (moved.includes(ch) && !marks[k]) marks[k] = 'soft'; });
        return marks;
      };
      const after = (letters, moved) => {
        const marks = {};
        letters.forEach((ch, k) => { if (moved.includes(ch)) marks[k] = 'hl-soft'; });
        return marks;
      };
      renderDisk(h.leftHost, st.left, before(st.left, st.moved.LEFT, { [st.readIdx]: 'hl' }));
      renderDisk(h.rightHost, st.right, before(st.right, st.moved.RIGHT, { [st.i]: 'hl' }));
      stripRow(h.afterHost, 'Left', st.leftAfter, after(st.leftAfter, st.moved.LEFT));
      stripRow(h.afterHost, 'Right', st.rightAfter, after(st.rightAfter, st.moved.RIGHT));
    });
    if (state.kwHost) {
      state.kwHost.innerHTML = '';
      const pos = idx >= 0 ? state.tr.steps[idx].keywordPos : -1;
      stripRow(state.kwHost, null, state.tr.keyword.split(''), { [pos]: 'hl' });
    }
  }

  // ---------------------------------------------------------------------
  // Solitaire family: the deck as card tiles.
  // ---------------------------------------------------------------------
  function cardTile(label, cls) {
    const div = el('div', ('viz-card ' + (cls || '')).trim());
    div.textContent = label;
    return div;
  }
  function renderDeck(host, def, deck, marks, captionText, playingCards) {
    host.innerHTML = '';
    if (captionText) caption(host, captionText);
    const row = el('div', 'viz-card-row');
    deck.forEach((c, i) => {
      const cls = [];
      if (c > def.deck.nCards) cls.push('joker');
      else if (playingCards) { const suit = Math.floor((c - 1) / 13); if (suit === 1 || suit === 2) cls.push('red'); }
      if (i === 0) cls.push('top');
      if (i === deck.length - 1) cls.push('bottom');
      if (marks && marks[i]) cls.push(marks[i]);
      row.appendChild(cardTile(def.deck.label(c), cls.join(' ')));
    });
    host.appendChild(row);
  }
  function combineLine(mode, p, k, c) {
    const x = letterNum(p), y = letterNum(c);
    if (mode === 'sub') return `C = P − K = '${p}' (${x}) − ${k} = ${y} (mod 26) → C='${c}'.`;
    if (mode === 'beaufort') return `C = K − P = ${k} − '${p}' (${x}) = ${y} (mod 26) → C='${c}'.`;
    return `C = P + K = '${p}' (${x}) + ${k} = ${y} (mod 26) → C='${c}'.`;
  }
  function deckAdapter(def) {
    const hover = (state, idx, isPt) => {
      const step = state.tr.steps[idx];
      const last = step.rounds[step.rounds.length - 1];
      renderDeck(state.deckHost, def, last.deck, { [last.outIdx]: 'hl' },
        `After ${step.rounds.length > 1 ? 'the last round' : 'the round'} for this letter (output card highlighted)`, true);
      if (state.fbHost) {
        renderDeck(state.fbHost, def, step.feedback.deck, null,
          `Then after the feedback count cut by '${step.feedback.letter}' (value ${step.feedback.n})`, true);
      }
      const lines = step.rounds.map((r, k) => `Round ${k + 1}: ${r.ops.join(' ')}`);
      const values = step.rounds.filter((r) => !r.skipped).map((r) => r.value);
      if (values.length > 1) lines.push(`K = ${values.join(' + ')} = ${step.k}.`);
      lines.push(combineLine(def.deck.combine, step.ptChar, step.k, step.ctChar));
      if (step.feedback) lines.push(`Feedback: an extra count cut by '${step.feedback.letter}' (value ${step.feedback.n}).`);
      return linked(isPt, idx, lines.join('\n'));
    };
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        container.appendChild(el('div', 'viz-subheading', `Deck (${def.deck.size} cards, top → bottom, left → right)`));
        state.deckHost = el('div');
        container.appendChild(state.deckHost);
        renderDeck(state.deckHost, def, state.tr.initialDeck, null, 'After keying with the passphrase, before the first letter', true);
        if (def.deck.feedback) { state.fbHost = el('div'); container.appendChild(state.fbHost); }
        container.appendChild(el('p', 'viz-note',
          'Hover a letter to see the deck once it has produced that letter\'s keystream value, with the output card ' +
          'highlighted (the top and bottom cards are marked: they drive the next round\'s count cut and output). ' +
          'A round whose output is a joker is repeated when this variant skips jokers; the formula panel lists ' +
          'every round.'));
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { return hover(state, idx, true); },
      hoverCt(state, idx) { return hover(state, idx, false); },
    };
  }

  // Solitaire: Deck Substitution - letter cards, P's card and the card below.
  function letterDeckAdapter(def) {
    const hover = (state, idx, isPt) => {
      const st = state.tr.steps[idx];
      renderDeck(state.deckHost, def, st.deck, { [st.ptIdx]: 'hl-soft', [st.ctIdx]: 'hl' },
        'After this letter\'s round (dashed = P\'s card, solid = the card below it)', false);
      const wrapped = st.ctIdx < st.ptIdx ? ', wrapping from the bottom to the top' : '';
      const jokers = st.jokersPassed ? `, passing ${st.jokersPassed} joker${st.jokersPassed > 1 ? 's' : ''}` : '';
      return linked(isPt, idx, [`Round: ${st.ops.join(' ')}`,
        `P='${st.ptChar}' is card ${st.ptIdx + 1} from the top; the next letter card down${jokers}${wrapped} is '${st.ctChar}' → C='${st.ctChar}'.`].join('\n'));
    };
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        container.appendChild(el('div', 'viz-subheading', `Deck (${def.deck.size} cards: A-Z and two jokers, top → bottom)`));
        state.deckHost = el('div');
        container.appendChild(state.deckHost);
        renderDeck(state.deckHost, def, state.tr.initialDeck, null, 'After keying with the passphrase, before the first letter', false);
        container.appendChild(el('p', 'viz-note',
          'Each card is one letter. Before every letter the deck gets one Solitaire round; hover a letter to see ' +
          'the mixed deck with the plaintext letter\'s card (dashed) and the card just below it, the ciphertext ' +
          'letter (solid).'));
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { return hover(state, idx, true); },
      hoverCt(state, idx) { return hover(state, idx, false); },
    };
  }

  // Mirdek: No IV - the Mirdek adapter's own piles, fed from this cipher's
  // trace (which has the same shape as that adapter's state).
  function mirdekAdapter(def) {
    return Object.assign({}, ADAPTERS.mirdek, {
      build(pt, ct, key) { return Object.assign({ pt, ct, key }, def.trace(pt, key)); },
      formulaTemplate: def.formula,
    });
  }

  // ---------------------------------------------------------------------
  // RC4 / Spritz on 26: the state array S.
  // ---------------------------------------------------------------------
  function drawS(host, S, marks, captionText) {
    host.innerHTML = '';
    caption(host, captionText);
    stripRow(host, 'index', S.map((_, i) => i), null, 'viz-index');
    stripRow(host, 'S', S, marks);
  }
  function streamAdapter(def, describe, noteText) {
    const hover = (state, idx, isPt) => {
      const st = state.tr.steps[idx];
      const d = describe(state, idx, st);
      drawS(state.sHost, st.S, d.marks, `After letter ${idx + 1}'s swap`);
      return linked(isPt, idx, d.lines.join('\n'));
    };
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        container.appendChild(el('div', 'viz-subheading', 'State S (a permutation of 0-25)'));
        state.sHost = el('div');
        container.appendChild(state.sHost);
        drawS(state.sHost, state.tr.initialS, null, 'After the key schedule, before the first letter');
        container.appendChild(el('p', 'viz-note', noteText));
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { return hover(state, idx, true); },
      hoverCt(state, idx) { return hover(state, idx, false); },
    };
  }
  function rc4Describe(state, idx, st) {
    const prevJ = idx > 0 ? state.tr.steps[idx - 1].j : 0;
    const marks = {};
    addCls(marks, st.t, 'hl-mark');
    addCls(marks, st.j, 'hl-soft');
    marks[st.i] = 'hl';
    return {
      marks,
      lines: [
        `i = ${st.i};  j = j + S[i] = ${prevJ} + ${st.S[st.j]} = ${st.j} (mod 26).`,
        `Swap S[${st.i}] and S[${st.j}].`,
        `t = S[i] + S[j] = ${st.S[st.i]} + ${st.S[st.j]} = ${st.t} (mod 26);  K = S[${st.t}] = ${st.k}.`,
        `C = P + K = '${st.ptChar}' (${letterNum(st.ptChar)}) + ${st.k} = '${st.ctChar}' (mod 26).`,
      ],
    };
  }
  function spritzDescribe(state, idx, st) {
    const marks = {};
    addCls(marks, st.c, 'hl-mark');
    addCls(marks, st.j, 'hl-soft');
    marks[st.i] = 'hl';
    return {
      marks,
      lines: [
        `i = i + w = ${st.i};  j = k + S[j + S[i]] = ${st.j};  k = i + k + S[j] = ${st.k}  (all mod 26).`,
        `Swap S[${st.i}] and S[${st.j}].`,
        `z = S[j + S[i + S[z + k]]], working outward (mod 26):  z + k = ${st.zPrev} + ${st.k} = ${st.a};  ` +
          `i + S[${st.a}] = ${st.i} + ${st.S[st.a]} = ${st.b};  j + S[${st.b}] = ${st.j} + ${st.S[st.b]} = ${st.c};  z = S[${st.c}] = ${st.z}.`,
        `C = P + z = '${st.ptChar}' (${letterNum(st.ptChar)}) + ${st.z} = '${st.ctChar}' (mod 26).`,
      ],
    };
  }

  // ---------------------------------------------------------------------
  // ElsieFour (LC4): the 6x6 state before and after each letter.
  // ---------------------------------------------------------------------
  function lc4Grid(host, grid, marks, captionText) {
    const wrap = el('div');
    caption(wrap, captionText);
    const table = el('table', 'viz-table');
    grid.forEach((row, r) => {
      const tr = el('tr');
      row.forEach((sym, c) => {
        const td = el('td', marks[r + ',' + c] || '', sym);
        tr.appendChild(td);
      });
      table.appendChild(tr);
    });
    wrap.appendChild(table);
    host.appendChild(wrap);
  }
  function lc4Adapter(def) {
    const hover = (state, idx, isPt) => {
      const st = state.tr.steps[idx];
      state.gridHost.innerHTML = '';
      const before = {};
      addCls(before, st.mi + ',' + st.mj, 'hl-mark');
      addCls(before, st.r + ',' + st.c, 'hl-soft');
      before[st.x + ',' + st.y] = 'hl';
      lc4Grid(state.gridHost, st.grid, before, 'Before (dashed = marker, outlined = P, solid = C)');
      const after = {};
      for (let q = 0; q < 6; q++) { addCls(after, st.r + ',' + q, 'hl-soft'); if (q !== st.r) addCls(after, q + ',' + st.colY, 'hl-soft'); }
      addCls(after, st.miAfter + ',' + st.mjAfter, 'hl-mark');
      lc4Grid(state.gridHost, st.gridAfter, after, 'After (rotated row and column outlined, marker dashed)');
      const mv = st.dy * 6 + st.dx;
      return linked(isPt, idx, [
        `Marker at row ${st.mi}, column ${st.mj}: tile '${st.markerSym}' (value ${mv}) → move down ⌊${mv}/6⌋ = ${st.dy}, right ${mv} mod 6 = ${st.dx}.`,
        `P='${st.ptChar}' is at row ${st.r}, column ${st.c} → C = row ${st.x}, column ${st.y} = '${st.ctChar}'.`,
        `Rotate row ${st.r} right by one, then C's column (now column ${st.colY}) down by one; the marker moves with its tile.`,
        `Move the marker by C's value ${st.cv}: down ${Math.floor(st.cv / 6)}, right ${st.cv % 6} → row ${st.miAfter}, column ${st.mjAfter}.`,
      ].join('\n'));
    };
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        container.appendChild(el('div', 'viz-subheading', '6×6 state (symbol values: # = 0, _ = 1, 2-9 = 2-9, A-Z = 10-35)'));
        state.gridHost = el('div', 'viz-grid-pair');
        container.appendChild(state.gridHost);
        lc4Grid(state.gridHost, state.tr.initialGrid, { [state.tr.initialMarker.join(',')]: 'hl-mark' },
          state.key.nonce ? `After enciphering the nonce '${state.key.nonce}' (output discarded), before the first letter` : 'Before the first letter (no nonce)');
        container.appendChild(el('p', 'viz-note',
          'Hover a letter to see the state before and after it: the marker tile (dashed) gives the step right and ' +
          'down from P (outlined) to C (solid); then P\'s row rotates right, C\'s column rotates down, and the ' +
          'marker moves by C\'s value.'));
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { return hover(state, idx, true); },
      hoverCt(state, idx) { return hover(state, idx, false); },
    };
  }

  // ---------------------------------------------------------------------
  // Kryha stepping disk: outer ring over the turned disk, and the steps.
  // ---------------------------------------------------------------------
  function kryhaAdapter(def) {
    const draw = (state, r, j, stepIdx) => {
      const k = state.key;
      state.ringHost.innerHTML = '';
      const outer = k.outer.split('');
      const marks = j >= 0 ? { [j]: 'hl' } : null;
      caption(state.ringHost, `Disk offset ${r}`);
      stripRow(state.ringHost, 'Outer (P)', outer, marks);
      stripRow(state.ringHost, 'Disk (C)', outer.map((_, q) => k.inner[mod(q + r, 26)]), marks);
      state.stepHost.innerHTML = '';
      stripRow(state.stepHost, null, k.steps, stepIdx >= 0 ? { [stepIdx]: 'hl' } : null);
    };
    const hover = (state, idx, isPt) => {
      const st = state.tr.steps[idx];
      draw(state, st.r, st.j, st.stepIdx);
      return linked(isPt, idx, [
        `Disk offset r = ${st.r}:  P='${st.ptChar}' is at OUTER[${st.j}]  →  C = INNER[(${st.j} + ${st.r}) mod 26] = INNER[${st.idx}] = '${st.ctChar}'.`,
        `Then the disk turns by ${st.step} (stepping-wheel sector ${st.stepIdx + 1} of ${state.key.steps.length}).`,
      ].join('\n'));
    };
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        container.appendChild(el('div', 'viz-subheading', 'Outer ring over the cipher disk'));
        state.ringHost = el('div');
        container.appendChild(state.ringHost);
        container.appendChild(el('div', 'viz-subheading', 'Stepping wheel (disk turns per letter, cycling)'));
        state.stepHost = el('div');
        container.appendChild(state.stepHost);
        draw(state, mod(state.key.start, 26), -1, -1);
        container.appendChild(el('p', 'viz-note',
          'The second row is the cipher disk as it sits under the fixed outer ring. Hover a letter to see the disk ' +
          'at that letter\'s offset, the column used, and the stepping-wheel sector that turns the disk afterwards.'));
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { return hover(state, idx, true); },
      hoverCt(state, idx) { return hover(state, idx, false); },
    };
  }

  // ---------------------------------------------------------------------
  // Single stepping rotor: the effective substitution at each position.
  // ---------------------------------------------------------------------
  function rotorAdapter(def) {
    const draw = (state, s, p, a) => {
      const W = state.key.wiring;
      state.subHost.innerHTML = '';
      caption(state.subHost, `Rotor position s = ${s}`);
      const pm = p >= 0 ? { [p]: 'hl' } : null;
      stripRow(state.subHost, 'Plain', ALPHABET.split(''), pm);
      stripRow(state.subHost, 'Cipher', ALPHABET.split('').map((_, q) => numLetter(letterNum(W[mod(q + s, 26)]) - s)), pm);
      state.wireHost.innerHTML = '';
      const am = a >= 0 ? { [a]: 'hl-soft' } : null;
      stripRow(state.wireHost, 'Contact', ALPHABET.split(''), am);
      stripRow(state.wireHost, 'W', W.split(''), am);
    };
    const hover = (state, idx, isPt) => {
      const st = state.tr.steps[idx];
      const pn = letterNum(st.ptChar), wn = letterNum(st.w), cn = letterNum(st.ctChar);
      draw(state, st.s, pn, st.a);
      return linked(isPt, idx,
        `Rotor position s = ${st.s}.  P='${st.ptChar}' (${pn}) enters contact (P + s) mod 26 = ${st.a} ('${ALPHABET[st.a]}'), ` +
        `is wired to W[${st.a}] = '${st.w}' (${wn}), and leaves at (${wn} − ${st.s}) mod 26 = ${cn}  →  C='${st.ctChar}'.`);
    };
    return {
      build: tracedBuild(def),
      renderKeyPanel(container, state) {
        container.appendChild(el('div', 'viz-subheading', 'Substitution at this rotor position'));
        state.subHost = el('div');
        container.appendChild(state.subHost);
        container.appendChild(el('div', 'viz-subheading', 'Rotor wiring W (contact → wired letter)'));
        state.wireHost = el('div');
        container.appendChild(state.wireHost);
        draw(state, mod(state.key.start, 26), -1, -1);
        container.appendChild(el('p', 'viz-note',
          'The rotor steps once per letter, so the whole substitution shifts: hover a letter to see the alphabet ' +
          'in force for it and the wire it went through.'));
      },
      formulaTemplate: def.formula,
      hoverPt(state, idx) { return hover(state, idx, true); },
      hoverCt(state, idx) { return hover(state, idx, false); },
    };
  }

  // ---------------------------------------------------------------------
  // Register an adapter and sample for every cipher that names a vizKind.
  // ---------------------------------------------------------------------
  const MAKERS = {
    chao: chaoAdapter,
    solitaire_deck: deckAdapter,
    letter_deck: letterDeckAdapter,
    mirdek: mirdekAdapter,
    rc4: (def) => streamAdapter(def, rc4Describe,
      'Hover a letter to see S after that letter\'s swap: solid = S[i], outlined = S[j] (the two just swapped), dashed = S[t], the keystream value K.'),
    spritz: (def) => streamAdapter(def, spritzDescribe,
      'Hover a letter to see S after that letter\'s swap: solid = S[i], outlined = S[j] (the two just swapped), dashed = the cell z is read from.'),
    lc4: lc4Adapter,
    kryha: kryhaAdapter,
    rotor: rotorAdapter,
  };
  Object.keys(CIPHERS).forEach((id) => {
    const def = CIPHERS[id];
    if (!def.vizKind || ADAPTERS[id]) return;
    ADAPTERS[id] = MAKERS[def.vizKind](def);
    if (def.sample && !SAMPLES[id]) SAMPLES[id] = def.sample;
  });
})(typeof window !== 'undefined' ? window : globalThis);
