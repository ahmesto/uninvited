/* Uninvited Intel: keys.js. The layer stack and the keyboard.
   Load it before receipt.js, drawer.js and palette.js (all deferred, in that order).

   - UNV.layers: one stack shared by the receipt popover, drawers, the palette and the
     ? sheet. Esc closes the top layer only, and focus goes back to what opened it. While a
     modal layer is open, everything else on the page is inert (audit M22).
   - ? opens the shortcut sheet, generated from the NAV tree the shell embeds in
     <script type="application/json" id="unv-nav"> (routes.client_table()).
   - G then a letter jumps to the page NAV gives that letter. / opens the palette.
   - P pauses all motion: html.paused, and an 'unv:pause' event with {paused}.
   - Single-letter shortcuts can be turned off (WCAG 2.1.4, audit M18). The choice is kept
     in localStorage under unv-keys and mirrored as html.keys-off.
   - Keys are ignored while typing in a field, a select or editable text.
   Words go in through textContent only; nothing is parsed from a string except the
   embedded NAV JSON. */
(function () {
  'use strict';

  var UNV = window.UNV = window.UNV || {};
  var root = document.documentElement;
  var STORE = 'unv-keys';
  var CHORD_MS = 1200;

  /* ---------- a small element builder: text only ---------- */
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
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
  }

  function typing(t) {
    if (!t || t === document.body || t.nodeType !== 1) return false;
    if (t.isContentEditable) return true;
    var tag = t.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
  }

  /* ---------- the NAV tree ---------- */
  var navCache = null;
  function nav() {
    if (navCache) return navCache;
    var groups = [];
    var node = document.getElementById('unv-nav');
    if (node) {
      try {
        var data = JSON.parse(node.textContent || '{}');
        if (data && Array.isArray(data.nav)) groups = data.nav;
        UNV.routes = data && data.routes ? data.routes : null;
      } catch (e) { groups = []; }
    }
    if (!groups.length) {
      /* Without the embedded tree, read the server-rendered sidebar. It has no G keys. */
      var items = [];
      document.querySelectorAll('#side .side-nav a[href]').forEach(function (a) {
        var l = a.querySelector('.side-l');
        items.push({ label: (l ? l.textContent : a.textContent).trim(), href: a.getAttribute('href'), key: '' });
      });
      if (items.length) groups = [{ title: '', items: items }];
    }
    navCache = groups;
    return groups;
  }
  UNV.nav = nav;

  /* ---------- the single-letter switch ---------- */
  function readOn() {
    try { return window.localStorage.getItem(STORE) !== 'off'; } catch (e) { return true; }
  }
  var on = readOn();
  function syncClass() { root.classList.toggle('keys-off', !on); }
  syncClass();
  UNV.keys = {
    on: function () { return on; },
    set: function (value) {
      on = !!value;
      try {
        if (on) window.localStorage.removeItem(STORE); else window.localStorage.setItem(STORE, 'off');
      } catch (e) { /* private mode: the choice lasts for this page */ }
      syncClass();
      document.dispatchEvent(new CustomEvent('unv:keys', { detail: { on: on } }));
    },
    typing: typing
  };

  /* ---------- pause ---------- */
  /* One pause contract for every module: html.paused and html.is-paused (term.js, globe.js and
     home.css read is-paused), the 'unv:pause' event, and 'unv:motion' for globe.js. */
  var paused = root.classList.contains('paused') || root.classList.contains('is-paused');
  function markPaused() {
    root.classList.toggle('paused', paused);
    root.classList.toggle('is-paused', paused);
  }
  UNV.paused = function () { return paused; };
  UNV.setPaused = function (value) {
    paused = !!value;
    markPaused();
    document.dispatchEvent(new CustomEvent('unv:pause', { detail: { paused: paused, from: 'keys' } }));
    document.dispatchEvent(new CustomEvent('unv:motion', { detail: { paused: paused } }));
    announce(paused ? 'Motion paused' : 'Motion resumed');
  };
  /* another module (the terminal's Play button) may resume motion itself: follow it */
  document.addEventListener('unv:pause', function (ev) {
    var d = ev.detail || {};
    if (d.from === 'keys' || typeof d.paused !== 'boolean' || d.paused === paused) return;
    paused = d.paused;
    markPaused();
    document.dispatchEvent(new CustomEvent('unv:motion', { detail: { paused: paused } }));
  });

  var live = null;
  function announce(text) {
    if (!live) {
      live = h('div', { class: 'sr-only', role: 'status', 'aria-live': 'polite', 'data-layer-skip': '' });
      document.body.appendChild(live);
    }
    live.textContent = '';
    window.setTimeout(function () { live.textContent = text; }, 30);
  }
  UNV.announce = announce;

  /* ---------- the layer stack ---------- */
  /* A layer is {el, modal, close(reason)}. close() removes the element and, unless the
     reason is 'silent', returns focus to the opener; it must call UNV.layers.remove(layer). */
  var stack = [];
  var inerted = [];

  function pageParts() {
    var out = [];
    for (var i = 0; i < document.body.children.length; i++) {
      var c = document.body.children[i];
      if (c.hasAttribute('data-layer') || c.hasAttribute('data-layer-skip')) continue;
      var tag = c.tagName;
      if (tag === 'SCRIPT' || tag === 'TEMPLATE' || tag === 'STYLE') continue;
      out.push(c);
    }
    return out;
  }

  function setInert(el, value) {
    if (value) {
      if (el.hasAttribute('inert')) return;
      el.setAttribute('inert', '');
      inerted.push(el);
    } else {
      var i = inerted.indexOf(el);
      if (i < 0) return;
      inerted.splice(i, 1);
      el.removeAttribute('inert');
    }
  }

  function settle() {
    var m = -1;
    for (var i = stack.length - 1; i >= 0; i--) { if (stack[i].modal) { m = i; break; } }
    var parts = pageParts();
    parts.forEach(function (p) { setInert(p, m >= 0); });
    /* Any element we made inert that is no longer a page part or a covered layer. */
    inerted.slice().forEach(function (el) {
      if (parts.indexOf(el) >= 0) return;
      var covered = false;
      for (var j = 0; j < m; j++) { if (stack[j].el === el) covered = true; }
      if (!covered) setInert(el, false);
    });
    stack.forEach(function (l, j) { if (l.el.parentNode === document.body) setInert(l.el, j < m); });
    root.classList.toggle('has-layer', stack.length > 0);
    root.classList.toggle('has-modal', m >= 0);
  }

  UNV.layers = {
    push: function (layer) {
      if (layer.modal) {
        /* A popover under a new modal layer is closed, not frozen. */
        stack.filter(function (l) { return !l.modal; }).forEach(function (l) { l.close('silent'); });
      }
      if (layer.el && !layer.el.hasAttribute('data-layer')) layer.el.setAttribute('data-layer', layer.kind || '');
      stack.push(layer);
      settle();
      return layer;
    },
    remove: function (layer) {
      var i = stack.indexOf(layer);
      if (i < 0) return;
      stack.splice(i, 1);
      setInert(layer.el, false);
      settle();
    },
    top: function () { return stack[stack.length - 1] || null; },
    all: function () { return stack.slice(); },
    closeTop: function () {
      var t = stack[stack.length - 1];
      if (!t) return false;
      t.close('esc');
      return true;
    },
    /* Keep Tab inside the top modal layer as well as making the page inert. */
    trap: function (ev, container) {
      if (ev.key !== 'Tab') return;
      var sel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea, [tabindex]:not([tabindex="-1"])';
      var f = Array.prototype.filter.call(container.querySelectorAll(sel), function (n) {
        return !n.closest('[inert]') && (n.offsetWidth || n.offsetHeight || n.getClientRects().length);
      });
      if (!f.length) { ev.preventDefault(); return; }
      var first = f[0], last = f[f.length - 1];
      if (ev.shiftKey && (document.activeElement === first || !container.contains(document.activeElement))) {
        ev.preventDefault(); last.focus();
      } else if (!ev.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) {
        ev.preventDefault(); first.focus();
      }
    },
    h: h
  };
  document.dispatchEvent(new CustomEvent('unv:layers'));

  function refocus(el) {
    if (el && el.isConnected && typeof el.focus === 'function') {
      try { el.focus({ preventScroll: true }); } catch (e) { el.focus(); }
    }
  }
  UNV.refocus = refocus;

  /* ---------- the ? sheet ---------- */
  var help = null;

  function keyRow(label, keys) {
    var ks = h('span', { class: 'help-keys' });
    keys.forEach(function (k, i) {
      if (i && k !== 'then') ks.appendChild(document.createTextNode(' '));
      if (k === 'then') ks.appendChild(h('span', { class: 'help-then', text: 'then' }));
      else ks.appendChild(h('kbd', { text: k }));
    });
    return h('div', { class: 'help-row' }, h('span', { text: label }), ks);
  }

  function openHelp() {
    if (help) return;
    var opener = document.activeElement;
    var x = h('button', { class: 'x-btn', type: 'button', 'aria-label': 'Close keyboard shortcuts', text: '\u00d7' });
    var general = h('div', { class: 'help-col' },
      h('h3', { class: 'label help-col-h', text: 'Anywhere' }),
      keyRow('Search', ['Ctrl', 'K']),
      keyRow('Search', ['/']),
      keyRow('This sheet', ['?']),
      keyRow('Fold the sidebar', ['[']),
      keyRow('Next row', ['J']),
      keyRow('Previous row', ['K']),
      keyRow('Open the row', ['Enter']),
      keyRow('Close the top layer', ['Esc']),
      keyRow('Pause all motion', ['P']));
    var goes = h('div', { class: 'help-col' }, h('h3', { class: 'label help-col-h', text: 'Go to' }));
    var n = 0;
    nav().forEach(function (g) {
      (g.items || []).forEach(function (it) {
        if (!it.key) return;
        goes.appendChild(keyRow(it.label, ['G', 'then', String(it.key).toUpperCase()]));
        n++;
      });
    });
    if (!n) goes.appendChild(h('p', { class: 'note', text: 'Page jumps need the site navigation, which did not load.' }));

    var box = h('input', { type: 'checkbox', id: 'help-keys-on', class: 'help-switch-in' });
    box.checked = on;
    box.addEventListener('change', function () { UNV.keys.set(box.checked); });
    var sw = h('div', { class: 'help-switch' },
      box,
      h('label', { for: 'help-keys-on', text: 'Single-letter shortcuts' }),
      h('span', { class: 'note', text: 'When off, only Ctrl K and Esc work. Kept in this browser.' }));

    var title = h('h2', { class: 'drawer-title', id: 'help-title', text: 'Keyboard shortcuts' });
    var card = h('div', { class: 'help-card', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'help-title' },
      h('div', { class: 'drawer-h' }, h('div', { class: 'grow' }, h('span', { class: 'label drawer-kind', text: 'Keys' }), title), x),
      h('div', { class: 'help-grid' }, general, goes),
      sw);
    help = h('div', { class: 'help' }, card);

    var layer = {
      el: help, modal: true, kind: 'help',
      close: function (reason) {
        if (!help) return;
        help.parentNode.removeChild(help);
        help = null;
        UNV.layers.remove(layer);
        if (reason !== 'silent') refocus(opener);
      }
    };
    x.addEventListener('click', function () { layer.close('user'); });
    help.addEventListener('mousedown', function (ev) { if (ev.target === help) layer.close('user'); });
    help.addEventListener('keydown', function (ev) { UNV.layers.trap(ev, card); });
    document.body.appendChild(help);
    UNV.layers.push(layer);
    x.focus();
    UNV.help.layer = layer;
  }
  UNV.help = function () {
    if (help && UNV.help.layer) UNV.help.layer.close('user'); else openHelp();
  };

  /* ---------- G then a letter ---------- */
  function goMap() {
    var map = {};
    nav().forEach(function (g) {
      (g.items || []).forEach(function (it) { if (it.key && it.href) map[String(it.key).toLowerCase()] = it.href; });
    });
    return map;
  }
  function safeHref(href) {
    /* Only same-site paths from the navigation tree. */
    return typeof href === 'string' && href.charAt(0) === '/' && href.charAt(1) !== '/' && href.charAt(1) !== '\\';
  }

  function openPalette() {
    if (UNV.palette && UNV.palette.open) { UNV.palette.open(); return true; }
    return false;
  }

  var chord = 0;

  /* Capture on window, so the top layer closes before chrome.js sees Esc, and so the
     off switch also covers the sidebar's [ key. */
  window.addEventListener('keydown', function (ev) {
    if (ev.defaultPrevented) return;
    if (ev.key === 'Escape') {
      if (UNV.layers.closeTop()) { ev.preventDefault(); ev.stopPropagation(); }
      return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey) { chord = 0; return; }
    if (typing(ev.target)) { chord = 0; return; }
    var k = ev.key || '';
    if (k.length !== 1) return;

    if (!on) {
      /* The switch covers every single-letter key, the sidebar's [ included. */
      if (k === '[') ev.stopPropagation();
      return;
    }
    var top = UNV.layers.top();
    if (top && top.modal && top.kind !== 'help') { chord = 0; return; }

    var lower = k.toLowerCase();
    if (chord && Date.now() - chord < CHORD_MS) {
      chord = 0;
      var href = goMap()[lower];
      if (href && safeHref(href)) { ev.preventDefault(); window.location.assign(href); }
      return;
    }
    chord = 0;
    if (ev.repeat) return;
    if (k === '?') { ev.preventDefault(); UNV.help(); return; }
    if (top) return;
    if (lower === 'g') { chord = Date.now(); return; }
    if (k === '/') { if (openPalette()) ev.preventDefault(); return; }
    if (lower === 'p') { ev.preventDefault(); UNV.setPaused(!paused); return; }
  }, true);

  /* Pause CSS motion while the tab is hidden as well (audit P22): a class, no pause event,
     so scripts that already stop on visibilitychange do not double up. */
  document.addEventListener('visibilitychange', function () {
    root.classList.toggle('tab-hidden', document.hidden);
  });

  /* Links and buttons that open the sheet: <a href="/trust#keys" data-keys-sheet>. */
  document.addEventListener('click', function (ev) {
    var t = ev.target && ev.target.closest ? ev.target.closest('[data-keys-sheet]') : null;
    if (!t || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    UNV.help();
  });
})();
