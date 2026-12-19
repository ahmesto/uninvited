/* Uninvited Intel: palette.js. The search palette: Ctrl K (Cmd K) or / (keys.js).
   Load after keys.js.

   Groups, in order:
     Pages    from the NAV tree the shell embeds (routes.client_table() in
              <script type="application/json" id="unv-nav">), filtered here.
     Results  from GET /search.json?q=... (uninvited/search.py), in the server's groups:
              {results: [{group, label, sub, href}], hint} or {redirect, label}
     Actions  keyboard shortcuts, pause motion, single-letter shortcuts on or off.
   A whole address is never sent to /search.json and never listed: the palette shows one row,
   "Press Enter to open this visitor", and Enter posts the address to /search in a form body,
   which answers with the visitor page by key. So the address stays out of every URL and every
   list. Text that only contains an address is refused in one sentence. Empty results say so
   plainly, with the server's hint. Ctrl Enter opens the search page itself.

   Every result is text written through textContent; links are same-site paths only. The
   sidebar's Search link (/search) opens the palette on a plain click and stays a real page
   without JS. */
(function () {
  'use strict';

  var UNV = window.UNV = window.UNV || {};
  var SEARCH = '/search';
  var SEARCH_JSON = '/search.json';
  var MAX_Q = 80;
  var DEBOUNCE_MS = 160;
  var MAX_LOCAL = 8;
  var IPV4_FULL = /(^|[^0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])/;
  var IPV6_LIKE = /(^|[^0-9a-f:])([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])/i;
  var DEFANGED = /\d{1,3}\[\.\]\d{1,3}\[\.\]\d{1,3}\[\.\]\d{1,3}/;

  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'text') el.textContent = String(v);
        else el.setAttribute(k, v === true ? '' : String(v));
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      var c = arguments[i];
      if (c === null || c === undefined || c === false) continue;
      el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }
  var SVGNS = 'http://www.w3.org/2000/svg';
  function searchIcon() {
    var s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('viewBox', '0 0 16 16');
    s.setAttribute('aria-hidden', 'true');
    s.setAttribute('focusable', 'false');
    var c = document.createElementNS(SVGNS, 'circle');
    c.setAttribute('cx', '7'); c.setAttribute('cy', '7'); c.setAttribute('r', '4.5');
    c.setAttribute('fill', 'none'); c.setAttribute('stroke', 'currentColor'); c.setAttribute('stroke-width', '1.5');
    var l = document.createElementNS(SVGNS, 'path');
    l.setAttribute('d', 'M10.5 10.5 14 14');
    l.setAttribute('stroke', 'currentColor'); l.setAttribute('stroke-width', '1.5'); l.setAttribute('stroke-linecap', 'round');
    s.appendChild(c); s.appendChild(l);
    return s;
  }

  function sameSitePath(href) {
    return typeof href === 'string' && href.charAt(0) === '/' && href.charAt(1) !== '/' && href.charAt(1) !== '\\';
  }

  /* A query that holds a whole address. A /24 such as 89.38.97 or 89.38.97.x is fine. */
  function looksLikeAddress(q) {
    var m = q.match(IPV4_FULL);
    if (m) {
      var ok = [m[2], m[3], m[4], m[5]].every(function (o) { return +o <= 255; });
      if (ok) return true;
    }
    if (DEFANGED.test(q)) return true;
    if (IPV6_LIKE.test(q) && (q.match(/:/g) || []).length >= 2) return true;
    return false;
  }
  UNV.looksLikeAddress = looksLikeAddress;

  /* The query is one address and nothing else (plain, defanged, or IPv6). */
  var IPV4_ONLY = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  var IPV6_ONLY = /^\[?[0-9a-f:.]+\]?$/i;
  function wholeAddress(q) {
    var s = String(q || '').trim().replace(/\[\.\]|\(\.\)/g, '.');
    var m = s.match(IPV4_ONLY);
    if (m) return [m[1], m[2], m[3], m[4]].every(function (o) { return +o <= 255; });
    return IPV6_ONLY.test(s) && (s.match(/:/g) || []).length >= 2 && s.length <= 47;
  }
  UNV.wholeAddress = wholeAddress;

  /* The search page. A whole address goes in a POST body, never in a URL. */
  function submitTo(q, asPost) {
    var text = String(q || '').trim().slice(0, MAX_Q);
    if (!asPost) {
      window.location.assign(SEARCH + '?' + new URLSearchParams({ q: text }).toString());
      return;
    }
    var field = h('input', { type: 'hidden', name: 'q' });
    field.value = text;
    var form = h('form', { method: 'post', action: SEARCH, hidden: true, 'data-layer-skip': '' }, field);
    document.body.appendChild(form);
    form.submit();
  }

  function pages() {
    var groups = UNV.nav ? UNV.nav() : [];
    var out = [];
    groups.forEach(function (g) {
      (g.items || []).forEach(function (it) {
        if (!sameSitePath(it.href)) return;
        out.push({ grp: 'Pages', k: 'Page', title: String(it.label || ''), sub: g.title ? String(g.title) : '',
                   href: it.href, hint: it.key ? 'G ' + String(it.key).toUpperCase() : '' });
      });
    });
    return out;
  }

  function actions() {
    var out = [];
    if (UNV.help) out.push({ grp: 'Actions', k: 'Keys', title: 'Keyboard shortcuts', sub: '', hint: '?', action: function () { UNV.help(); } });
    if (UNV.setPaused) out.push({ grp: 'Actions', k: 'Motion', title: UNV.paused && UNV.paused() ? 'Resume motion' : 'Pause all motion', sub: '', hint: 'P', action: function () { UNV.setPaused(!UNV.paused()); } });
    if (UNV.keys) {
      var on = UNV.keys.on();
      out.push({ grp: 'Actions', k: 'Keys', title: on ? 'Turn single-letter shortcuts off' : 'Turn single-letter shortcuts on', sub: '', hint: '',
                 action: function () { UNV.keys.set(!on); if (UNV.announce) UNV.announce(on ? 'Single-letter shortcuts off' : 'Single-letter shortcuts on'); } });
    }
    return out;
  }

  function match(it, q) {
    if (!q) return true;
    return (it.title + ' ' + it.sub + ' ' + it.k).toLowerCase().indexOf(q) >= 0;
  }

  /* ---------- server search ---------- */
  var serverGone = false;   // /search answered 404 once: stop asking on this page

  var KIND = { Pages: 'Page', Visitors: 'Visitor', Networks: 'Network', Exploits: 'Exploit', Campaigns: 'Campaign' };

  function serverSearch(q, signal) {
    if (serverGone) return Promise.resolve({ groups: [], hint: '', unavailable: true });
    var url = SEARCH_JSON + '?' + new URLSearchParams({ q: q.slice(0, MAX_Q) }).toString();
    return window.fetch(url, { credentials: 'same-origin', signal: signal, headers: { Accept: 'application/json' } })
      .then(function (res) {
        if (res.status === 404 || res.status === 405 || res.status === 501) { serverGone = true; return null; }
        if (!res.ok) throw new Error('status ' + res.status);
        return res.json();
      })
      .then(function (data) {
        if (data === null) return { groups: [], hint: '', unavailable: true };
        var groups = [];
        if (data && typeof data.redirect === 'string') {
          if (sameSitePath(data.redirect)) {
            groups.push({ grp: 'Go to', k: 'Open', title: String(data.label || 'Open this page').slice(0, 120),
                          sub: '', href: data.redirect });
          }
          return { groups: groups, hint: '' };
        }
        (data && Array.isArray(data.results) ? data.results : []).slice(0, 60).forEach(function (it) {
          if (!it || !sameSitePath(it.href)) return;
          var grp = String(it.group || 'Results').slice(0, 40);
          groups.push({ grp: grp, k: KIND[grp] || 'Result', title: String(it.label || '').slice(0, 200),
                        sub: String(it.sub || '').slice(0, 120), href: it.href });
        });
        return { groups: groups, hint: String(data && data.hint || '').slice(0, 200) };
      });
  }

  /* ---------- the dialog ---------- */
  var el = null, layer = null, opener = null, input = null, list = null, status = null;
  var items = [], sel = 0, timer = 0, ctl = null, lastQ = null, remote = [], remoteHint = '', remoteState = 'idle';

  function render() {
    var raw = input.value.trim();
    var q = raw.toLowerCase();
    list.textContent = '';
    items = [];
    if (raw && wholeAddress(raw)) {
      /* One row, and it does not repeat the address. */
      var visit = { grp: 'Visitor', k: 'Visitor', title: 'Press Enter to open this visitor',
                    sub: 'Opens its page if it has one', hint: 'Enter', action: function () { submitTo(raw, true); } };
      var vrow = h('div', { class: 'pal-item', role: 'option', id: 'pal-0', 'aria-selected': 'true' },
        h('span', { class: 'pal-k', text: visit.k }),
        h('span', { class: 'pal-t', text: visit.title }),
        h('span', { class: 'pal-m', text: visit.sub }),
        h('span', { class: 'pal-h', 'aria-hidden': 'true', text: visit.hint }));
      vrow.addEventListener('mousedown', function (ev) { ev.preventDefault(); });
      vrow.addEventListener('click', function () { go(visit); });
      list.appendChild(vrow);
      items = [vrow];
      items.data = [visit];
      sel = 0;
      input.setAttribute('aria-activedescendant', 'pal-0');
      status.textContent = 'Press Enter to open this visitor.';
      return;
    }
    if (raw && looksLikeAddress(raw)) {
      list.appendChild(h('div', { class: 'pal-empty', text: 'Type the address on its own to open its visitor page, or search by the /24, such as 203.0.113.x.' }));
      status.textContent = 'Type the address on its own, or search by the /24.';
      input.removeAttribute('aria-activedescendant');
      return;
    }

    var local = pages().filter(function (it) { return match(it, q); });
    if (q) local = local.slice(0, MAX_LOCAL);
    var acts = actions().filter(function (it) { return match(it, q); });
    var all = local.concat(q ? remote : [], acts);

    if (!all.length) {
      var msg;
      if (q && remoteState === 'loading') msg = 'Searching.';
      else if (q && remoteState === 'error') msg = 'Search did not answer. Pages and actions are still listed when they match.';
      else if (q && remoteHint) msg = 'Nothing matches "' + raw.slice(0, 60) + '". ' + remoteHint;
      else msg = 'Nothing matches "' + raw.slice(0, 60) + '".';
      list.appendChild(h('div', { class: 'pal-empty', text: msg }));
      status.textContent = msg;
      input.removeAttribute('aria-activedescendant');
      return;
    }

    var g = null;
    all.forEach(function (it, i) {
      if (it.grp !== g) {
        g = it.grp;
        list.appendChild(h('div', { class: 'pal-grp', role: 'presentation', text: g }));
      }
      var row = h('div', { class: 'pal-item', role: 'option', id: 'pal-' + i, 'aria-selected': i === sel ? 'true' : 'false' },
        h('span', { class: 'pal-k', text: it.k }),
        h('span', { class: 'pal-t', text: it.title }),
        it.sub ? h('span', { class: 'pal-m', text: it.sub }) : null,
        it.hint ? h('span', { class: 'pal-h', 'aria-hidden': 'true', text: it.hint }) : null,
        it.href ? h('span', { class: 'pal-tag', text: 'page' }) : null);
      row.addEventListener('mousemove', function () { if (sel !== i) select(i); });
      row.addEventListener('mousedown', function (ev) { ev.preventDefault(); });
      row.addEventListener('click', function () { go(it); });
      list.appendChild(row);
      items.push(row);
    });
    items.data = all;
    if (sel >= all.length) sel = 0;
    select(sel);
    var n = all.length;
    status.textContent = n + (n === 1 ? ' result' : ' results') + (q && remoteState === 'loading' ? ', still searching' : '');
  }

  function select(i) {
    if (!items.length) return;
    sel = Math.max(0, Math.min(items.length - 1, i));
    items.forEach(function (r, j) { r.setAttribute('aria-selected', j === sel ? 'true' : 'false'); });
    var cur = items[sel];
    input.setAttribute('aria-activedescendant', cur.id);
    cur.scrollIntoView({ block: 'nearest' });
  }

  function go(it) {
    close('silent');
    if (it.action) { it.action(); return; }
    if (sameSitePath(it.href)) window.location.assign(it.href);
  }

  /* Ctrl Enter (Cmd Enter): the search page itself, with this query. */
  function fullPage() {
    var raw = input.value.trim();
    close('silent');
    if (!raw) { window.location.assign(SEARCH); return; }
    submitTo(raw, wholeAddress(raw) || looksLikeAddress(raw));
  }

  function query() {
    var raw = input.value.trim();
    if (timer) { window.clearTimeout(timer); timer = 0; }
    if (raw === lastQ) return;
    lastQ = raw;
    if (ctl) { try { ctl.abort(); } catch (e) { /* ignore */ } ctl = null; }
    remote = []; remoteHint = '';
    if (!raw || raw.length < 2 || looksLikeAddress(raw) || serverGone) {
      remoteState = 'idle';
      render();
      return;
    }
    remoteState = 'loading';
    render();
    timer = window.setTimeout(function () {
      timer = 0;
      ctl = 'AbortController' in window ? new AbortController() : null;
      var mine = ctl;
      serverSearch(raw, ctl ? ctl.signal : undefined).then(function (res) {
        if (!el || mine !== ctl || input.value.trim() !== raw) return;
        remote = res.groups;
        remoteHint = res.hint || '';
        remoteState = 'done';
        render();
      }).catch(function (err) {
        if (err && err.name === 'AbortError') return;
        if (!el || mine !== ctl) return;
        remoteState = 'error';
        render();
      });
    }, DEBOUNCE_MS);
  }

  function open(initial) {
    if (el) { input.focus(); return; }
    if (UNV.receipt && UNV.receipt.close) UNV.receipt.close();
    opener = document.activeElement;
    sel = 0; lastQ = null; remote = []; remoteHint = ''; remoteState = 'idle';
    input = h('input', { type: 'search', placeholder: 'Pages, a /24, an AS number, a CVE id, an exploit, a campaign',
                         'aria-label': 'Search', autocomplete: 'off', spellcheck: 'false', enterkeyhint: 'go', maxlength: String(MAX_Q),
                         role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'pal-list', 'aria-autocomplete': 'list' });
    list = h('div', { class: 'pal-list', id: 'pal-list', role: 'listbox', 'aria-label': 'Results' });
    status = h('div', { class: 'sr-only', role: 'status', 'aria-live': 'polite' });
    var dialog = h('div', { class: 'pal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Search' },
      h('div', { class: 'pal-in' }, searchIcon(), input, h('kbd', { class: 'pal-esc', text: 'Esc' })),
      list, status,
      h('div', { class: 'pal-f' },
        h('span', null, h('kbd', { text: '\u2191' }), h('kbd', { text: '\u2193' }), ' move'),
        h('span', null, h('kbd', { text: 'Enter' }), ' open'),
        h('span', null, h('kbd', { text: 'Ctrl' }), h('kbd', { text: 'Enter' }), ' full page')));
    el = h('div', { class: 'pal-scrim' }, dialog);
    el.addEventListener('mousedown', function (ev) { if (ev.target === el) close('user'); });
    dialog.addEventListener('keydown', function (ev) { if (UNV.layers) UNV.layers.trap(ev, dialog); });

    input.addEventListener('input', function () { sel = 0; query(); });
    input.addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowDown') { ev.preventDefault(); select(sel + 1); }
      else if (ev.key === 'ArrowUp') { ev.preventDefault(); select(sel - 1); }
      else if (ev.key === 'Home' && ev.ctrlKey) { ev.preventDefault(); select(0); }
      else if (ev.key === 'End' && ev.ctrlKey) { ev.preventDefault(); select(items.length - 1); }
      else if (ev.key === 'Enter') {
        ev.preventDefault();
        if (ev.isComposing) return;
        if (ev.ctrlKey || ev.metaKey) { fullPage(); return; }
        var data = items.data || [];
        if (data[sel]) go(data[sel]);
      }
    });

    layer = { el: el, modal: true, kind: 'palette', close: function (reason) { close(reason); } };
    document.body.appendChild(el);
    if (UNV.layers) UNV.layers.push(layer);
    if (initial) input.value = String(initial).slice(0, MAX_Q);
    render();
    if (initial) query();
    input.focus();
  }

  function close(reason) {
    if (!el) return;
    if (timer) { window.clearTimeout(timer); timer = 0; }
    if (ctl) { try { ctl.abort(); } catch (e) { /* ignore */ } ctl = null; }
    var node = el, l = layer;
    el = null; layer = null; items = [];
    if (node.parentNode) node.parentNode.removeChild(node);
    if (UNV.layers && l) UNV.layers.remove(l);
    if (reason !== 'silent' && opener && opener.isConnected && opener.focus) {
      try { opener.focus({ preventScroll: true }); } catch (e) { opener.focus(); }
    }
  }

  UNV.palette = {
    open: open,
    close: function () { close('user'); },
    isOpen: function () { return !!el; }
  };

  /* Ctrl K or Cmd K: not a single-letter key, so it works with shortcuts turned off. */
  document.addEventListener('keydown', function (ev) {
    if (!(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey) return;
    if (ev.key !== 'k' && ev.key !== 'K') return;
    ev.preventDefault();
    if (el) { close('user'); return; }
    var top = UNV.layers && UNV.layers.top();
    if (top && top.kind === 'help') top.close('silent');
    open();
  });

  /* The sidebar's Search link, and anything marked data-palette. */
  document.addEventListener('click', function (ev) {
    if (ev.defaultPrevented || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    var t = ev.target && ev.target.closest ? ev.target.closest('.side-search, [data-palette]') : null;
    if (!t) return;
    ev.preventDefault();
    open(t.getAttribute('data-palette') || '');
  });
})();
