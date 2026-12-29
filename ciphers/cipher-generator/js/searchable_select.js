// ============================================================================
// Searchable select: puts a type-to-filter combobox in front of a native
// <select>. The <select> stays in the DOM (hidden) as the source of truth, so
// code that reads `select.value` or listens for its 'change' event keeps
// working unchanged: picking an entry here sets the select's value and
// dispatches 'change' on it.
//
// Matching is case- and accent-insensitive ("vigenere" finds "Vigenère"), and
// every whitespace-separated word of the query must appear somewhere in the
// label, in any order ("quag col" finds "Composite: Quagmire II -> ...
// Columnar ..."). Labels that start with the query are listed first, then
// labels where every query word starts a word, then the rest; within each
// group the select's own order is kept.
//
//   makeSearchableSelect(selectEl, { placeholder, noun })
//     -> { input, refresh }   (refresh() re-syncs the shown label after code
//                              changes select.value without firing 'change')
// ============================================================================

(function (global) {
  'use strict';

  // Fold a string for matching (lower-case, diacritics stripped), and keep,
  // for each folded character, the [start, end) span of the original
  // character it came from, so matches can be highlighted in the original.
  function fold(text) {
    let s = '';
    const starts = [];
    const ends = [];
    for (let i = 0; i < text.length;) {
      const ch = String.fromCodePoint(text.codePointAt(i));
      const f = ch.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
      for (let k = 0; k < f.length; k++) { s += f[k]; starts.push(i); ends.push(i + ch.length); }
      i += ch.length;
    }
    return { s, starts, ends };
  }

  const isWordChar = (c) => /[a-z0-9]/.test(c);

  function startsAWord(s, token) {
    for (let i = s.indexOf(token); i !== -1; i = s.indexOf(token, i + 1)) {
      if (i === 0 || !isWordChar(s[i - 1])) return true;
    }
    return false;
  }

  // Merged [start, end) ranges, in original-label coordinates, of every
  // occurrence of every token.
  function matchRanges(folded, tokens) {
    const ranges = [];
    tokens.forEach((t) => {
      for (let i = folded.s.indexOf(t); i !== -1; i = folded.s.indexOf(t, i + 1)) {
        ranges.push([folded.starts[i], folded.ends[i + t.length - 1]]);
      }
    });
    ranges.sort((a, b) => a[0] - b[0]);
    const merged = [];
    ranges.forEach((r) => {
      const last = merged[merged.length - 1];
      if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
      else merged.push(r.slice());
    });
    return merged;
  }

  function appendHighlighted(el, label, ranges) {
    let pos = 0;
    ranges.forEach(([a, b]) => {
      if (a > pos) el.appendChild(document.createTextNode(label.slice(pos, a)));
      const mark = document.createElement('mark');
      mark.textContent = label.slice(a, b);
      el.appendChild(mark);
      pos = b;
    });
    if (pos < label.length) el.appendChild(document.createTextNode(label.slice(pos)));
  }

  let instanceCount = 0;

  function makeSearchableSelect(select, opts) {
    opts = opts || {};
    const noun = opts.noun || 'options';
    const baseId = select.id || ('searchableSelect' + (++instanceCount));

    const wrap = document.createElement('div');
    wrap.className = 'combo';

    const input = document.createElement('input');
    input.type = 'text';
    input.id = baseId + 'Search';
    input.className = 'combo-input';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.placeholder = opts.placeholder || 'Type to search…';
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-expanded', 'false');

    const popup = document.createElement('div');
    popup.className = 'combo-popup';
    popup.hidden = true;

    const status = document.createElement('div');
    status.className = 'combo-status';
    status.setAttribute('aria-live', 'polite');

    const list = document.createElement('ul');
    list.className = 'combo-list';
    list.id = baseId + 'Listbox';
    list.setAttribute('role', 'listbox');
    input.setAttribute('aria-controls', list.id);

    popup.appendChild(status);
    popup.appendChild(list);
    wrap.appendChild(input);
    wrap.appendChild(popup);
    select.parentNode.insertBefore(wrap, select);

    select.hidden = true;
    select.tabIndex = -1;
    select.setAttribute('aria-hidden', 'true');

    let items = [];     // every option: { value, label, folded }
    let shown = [];     // the filtered subset currently listed
    let active = -1;    // index into `shown` of the keyboard/hover highlight
    let isOpen = false;

    function currentLabel() {
      const opt = select.options[select.selectedIndex];
      return opt ? opt.textContent : '';
    }

    function refresh() {
      const label = currentLabel();
      input.value = label;
      input.title = label;
    }

    function readItems() {
      items = Array.from(select.options)
        .filter((o) => !o.disabled)
        .map((o) => ({ value: o.value, label: o.textContent, folded: fold(o.textContent) }));
    }

    function ensureVisible(li) {
      const top = li.offsetTop;
      const bottom = top + li.offsetHeight;
      if (top < list.scrollTop) list.scrollTop = top;
      else if (bottom > list.scrollTop + list.clientHeight) list.scrollTop = bottom - list.clientHeight;
    }

    function setActive(i, scroll) {
      const prev = list.children[active];
      if (prev && prev.classList.contains('combo-option')) {
        prev.classList.remove('is-active');
        prev.setAttribute('aria-selected', 'false');
      }
      active = shown.length ? Math.max(0, Math.min(shown.length - 1, i)) : -1;
      const li = list.children[active];
      if (active >= 0 && li) {
        li.classList.add('is-active');
        li.setAttribute('aria-selected', 'true');
        input.setAttribute('aria-activedescendant', li.id);
        if (scroll) ensureVisible(li);
      } else {
        input.removeAttribute('aria-activedescendant');
      }
    }

    function render(query) {
      const tokens = fold(query.trim()).s.split(/\s+/).filter(Boolean);
      if (!tokens.length) {
        shown = items.map((it) => ({ it, ranges: [] }));
      } else {
        const q = tokens.join(' ');
        const hits = [];
        items.forEach((it, order) => {
          const s = it.folded.s;
          if (!tokens.every((t) => s.includes(t))) return;
          const rank = s.startsWith(q) ? 0 : tokens.every((t) => startsAWord(s, t)) ? 1 : 2;
          hits.push({ it, rank, order, ranges: matchRanges(it.folded, tokens) });
        });
        hits.sort((a, b) => a.rank - b.rank || a.order - b.order);
        shown = hits;
      }

      const frag = document.createDocumentFragment();
      shown.forEach((entry, i) => {
        const li = document.createElement('li');
        li.className = 'combo-option';
        li.id = list.id + '-opt-' + i;
        li.dataset.index = String(i);
        li.setAttribute('role', 'option');
        li.setAttribute('aria-selected', 'false');
        if (entry.it.value === select.value) li.classList.add('is-current');
        appendHighlighted(li, entry.it.label, entry.ranges);
        frag.appendChild(li);
      });
      if (!shown.length) {
        const li = document.createElement('li');
        li.className = 'combo-empty';
        li.textContent = `No ${noun} match “${query.trim()}”.`;
        frag.appendChild(li);
      }
      list.replaceChildren(frag);
      list.scrollTop = 0;
      active = -1;

      status.textContent = tokens.length
        ? `${shown.length} of ${items.length} ${noun}`
        : `${items.length} ${noun}. Type to filter.`;
    }

    function open() {
      if (isOpen) return;
      isOpen = true;
      readItems();
      render('');
      popup.hidden = false;
      wrap.classList.add('open');
      input.setAttribute('aria-expanded', 'true');
      // Start on the current choice, scrolled to the middle of the list.
      const cur = shown.findIndex((e) => e.it.value === select.value);
      setActive(cur >= 0 ? cur : 0, false);
      const li = list.children[active];
      if (li) list.scrollTop = li.offsetTop - (list.clientHeight - li.offsetHeight) / 2;
    }

    function close(restore) {
      if (!isOpen) return;
      isOpen = false;
      popup.hidden = true;
      wrap.classList.remove('open');
      input.setAttribute('aria-expanded', 'false');
      input.removeAttribute('aria-activedescendant');
      if (restore) refresh();
    }

    function choose(i) {
      const entry = shown[i];
      if (!entry) return;
      const changed = select.value !== entry.it.value;
      select.value = entry.it.value;
      close(false);
      refresh();
      input.select();
      if (changed) select.dispatchEvent(new Event('change', { bubbles: true }));
    }

    // Focusing selects the whole label, so typing starts a fresh search.
    // A mouse click would immediately collapse that selection on mouseup, so
    // swallow the mouseup that ends a click-to-focus. Clicking the input while
    // it's already focused but closed (e.g. just after choosing) reopens it
    // the same way.
    let clickFocus = false;
    input.addEventListener('mousedown', (e) => {
      if (document.activeElement !== input) clickFocus = true;
      else if (!isOpen) { e.preventDefault(); clickFocus = true; refresh(); input.select(); open(); }
    });
    input.addEventListener('mouseup', (e) => {
      if (clickFocus) { e.preventDefault(); clickFocus = false; }
    });
    input.addEventListener('focus', () => { input.select(); open(); });
    input.addEventListener('blur', () => { clickFocus = false; close(true); });

    input.addEventListener('input', () => {
      if (!isOpen) open();
      render(input.value);
      setActive(0, true);
    });

    input.addEventListener('keydown', (e) => {
      const page = Math.max(1, Math.floor(list.clientHeight / 28) - 1);
      switch (e.key) {
        case 'ArrowDown':
          e.preventDefault();
          if (!isOpen) open(); else setActive(active + 1, true);
          break;
        case 'ArrowUp':
          e.preventDefault();
          if (!isOpen) open(); else setActive(active - 1, true);
          break;
        case 'PageDown':
          if (isOpen) { e.preventDefault(); setActive(active + page, true); }
          break;
        case 'PageUp':
          if (isOpen) { e.preventDefault(); setActive(active - page, true); }
          break;
        case 'Enter':
          e.preventDefault();
          if (isOpen) choose(active); else open();
          break;
        case 'Escape':
          if (isOpen) { e.preventDefault(); close(true); input.select(); }
          break;
        default:
          break;
      }
    });

    // Keep focus in the input while clicking the list (including its
    // scrollbar), so the blur handler doesn't close it mid-click.
    popup.addEventListener('mousedown', (e) => e.preventDefault());
    list.addEventListener('click', (e) => {
      const li = e.target.closest('.combo-option');
      if (li) choose(Number(li.dataset.index));
    });
    // mousemove rather than mouseover: arrow-key scrolling under a resting
    // pointer shouldn't steal the highlight.
    list.addEventListener('mousemove', (e) => {
      const li = e.target.closest('.combo-option');
      if (li && Number(li.dataset.index) !== active) setActive(Number(li.dataset.index), false);
    });

    // Stay in sync if something else changes the select and announces it.
    select.addEventListener('change', () => { if (!isOpen) refresh(); });

    refresh();
    return { input, refresh };
  }

  global.makeSearchableSelect = makeSearchableSelect;
})(typeof window !== 'undefined' ? window : globalThis);
