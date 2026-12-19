/* Uninvited Intel: drawer.js. Right-hand drawers, two deep (audit M8, B10, M22).
   Load after keys.js.

   An opener is a real link to a real page, marked with the drawer it can open:
     <a href="/ip/abcdefghijklmnop" data-drawer="ip" data-id="abcdefghijklmnop">89.38.97.x NL</a>
   A plain click opens the drawer; Ctrl, Cmd, Shift, Alt or middle click follow the link.
   Without JS, or when the drawer cannot be filled, the link simply goes to its page.

   Content is a server-rendered HTML fragment from GET /fragment/{kind}/{id}. Its outermost
   element may carry data-title, data-kind-label, data-href and data-page-label for the
   drawer head and the full-page link. That route is not served yet, so FRAGMENTS is off and
   every opener goes to its own page. With FRAGMENTS on, a 404, 405 or 501 answer still falls
   back to the opener's page. The fragment is trusted server output, already
   escaped; it is still parsed inert (DOMParser runs no script) and stripped of script,
   style, frames, event-handler and style attributes and non-http links before use.

   State lives in the hash: #d=kind:id[,kind:id]. Opening pushes a history entry, so Back
   closes the drawer instead of leaving the page; replacing the second drawer replaces the
   entry. hashchange and popstate reconcile the stack with the hash. An item already in the
   stack is not opened twice: the stack pops back to it.

   Rows: inside a table marked data-jk, J and K move a selected row and Enter opens it once
   (the keydown is consumed, so the same Enter cannot press the drawer's Close button). */
(function () {
  'use strict';

  var UNV = window.UNV = window.UNV || {};
  var MAX = 2;
  var KIND_RX = /^[a-z][a-z0-9_]{0,15}$/;
  var ID_RX = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
  var KIND = { ip: 'Visitor', session: 'Session', campaign: 'Campaign', exploit: 'Exploit',
               sensor: 'Sensor', machine: 'Machine', note: 'Note', credential: 'Credential' };
  var REDUCED = window.matchMedia('(prefers-reduced-motion: reduce)');
  var DROP = 'script,style,link,meta,base,iframe,frame,frameset,object,embed,applet,noscript,template,portal';
  var URL_ATTRS = ['href', 'src', 'action', 'formaction', 'xlink:href', 'poster', 'srcset', 'background'];
  /* The server does not answer GET /fragment/{kind}/{id} yet. Until it does, an opener goes
     straight to its own page instead of asking for a fragment that is not there. */
  var FRAGMENTS = false;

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

  function sameSitePath(href) {
    return typeof href === 'string' && href.charAt(0) === '/' && href.charAt(1) !== '/' && href.charAt(1) !== '\\';
  }
  function keysOn() { return !UNV.keys || UNV.keys.on(); }
  function typing(t) { return UNV.keys ? UNV.keys.typing(t) : !!(t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))); }
  function focusEl(el) {
    if (!el || !el.isConnected || typeof el.focus !== 'function') return;
    try { el.focus({ preventScroll: true }); } catch (e) { el.focus(); }
  }
  function later(fn, ms) { return window.setTimeout(fn, REDUCED.matches ? 0 : ms); }

  /* ---------- the hash ---------- */
  function parseHash(hash) {
    var m = String(hash || '').match(/(?:^#|&)d=([^&]*)/);
    if (!m) return [];
    var out = [];
    m[1].split(',').forEach(function (p) {
      var i = p.indexOf(':');
      if (i < 1) return;
      var kind = p.slice(0, i), id;
      try { id = decodeURIComponent(p.slice(i + 1)); } catch (e) { return; }
      if (KIND_RX.test(kind) && ID_RX.test(id) && out.length < MAX) out.push({ kind: kind, id: id });
    });
    return out;
  }
  function hashFor(list) {
    var other = location.hash.replace(/^#/, '').split('&').filter(function (p) { return p && p.indexOf('d=') !== 0; });
    if (list.length) other.push('d=' + list.map(function (d) { return d.kind + ':' + encodeURIComponent(d.id); }).join(','));
    var hs = other.join('&');
    return location.pathname + location.search + (hs ? '#' + hs : '');
  }
  function writeHash(mode) {
    var url = hashFor(stack);
    try {
      if (mode === 'push') history.pushState({ unvd: stack.length }, '', url);
      else history.replaceState(stack.length ? { unvd: stack.length } : null, '', url);
    } catch (e) { /* history can refuse on some origins; the drawer still works */ }
  }

  /* ---------- fragments ---------- */
  function clean(doc) {
    doc.querySelectorAll(DROP).forEach(function (n) { n.parentNode.removeChild(n); });
    doc.querySelectorAll('*').forEach(function (n) {
      Array.prototype.slice.call(n.attributes).forEach(function (a) {
        var name = a.name.toLowerCase();
        if (name.indexOf('on') === 0 || name === 'style' || name === 'srcdoc' || name === 'id' && /^(side|main|unv-nav)$/.test(a.value)) {
          n.removeAttribute(a.name);
          return;
        }
        if (URL_ATTRS.indexOf(name) >= 0) {
          var v = a.value.trim().toLowerCase();
          var ok = v.charAt(0) === '/' && v.charAt(1) !== '/' && v.charAt(1) !== '\\' || v.charAt(0) === '#' ||
                   v.indexOf('https://') === 0 || v.indexOf('http://') === 0;
          if (!ok || name === 'srcset' || name === 'background') n.removeAttribute(a.name);
        }
      });
    });
  }

  function fetchFragment(kind, id, signal) {
    var url = '/fragment/' + encodeURIComponent(kind) + '/' + encodeURIComponent(id);
    return window.fetch(url, {
      credentials: 'same-origin', signal: signal, redirect: 'error',
      headers: { Accept: 'text/html', 'X-Requested-With': 'drawer' }
    }).then(function (res) {
      if (res.status === 404 || res.status === 405 || res.status === 501) return { missing: true, status: res.status };
      if (!res.ok) throw new Error('status ' + res.status);
      var type = res.headers.get('content-type') || '';
      if (type.indexOf('text/html') !== 0) throw new Error('type');
      return res.text().then(function (text) {
        var doc = new DOMParser().parseFromString(text, 'text/html');
        clean(doc);
        var rootEl = doc.body.firstElementChild;
        var meta = {};
        if (rootEl) {
          meta.title = rootEl.getAttribute('data-title') || '';
          meta.kindLabel = rootEl.getAttribute('data-kind-label') || '';
          meta.href = rootEl.getAttribute('data-href') || '';
          meta.pageLabel = rootEl.getAttribute('data-page-label') || '';
        }
        var frag = document.createDocumentFragment();
        Array.prototype.slice.call(doc.body.childNodes).forEach(function (n) { frag.appendChild(document.importNode(n, true)); });
        return { frag: frag, meta: meta };
      });
    });
  }

  /* ---------- the stack ---------- */
  var stack = [];   // {kind, id, el, opener, href, title, layer, ctl}
  var scrim = null;

  function same(a, b) { return a.kind === b.kind && a.id === b.id; }
  function indexOf(item) {
    for (var i = 0; i < stack.length; i++) { if (same(stack[i], item)) return i; }
    return -1;
  }

  function ensureScrim() {
    if (scrim) return;
    scrim = h('div', { class: 'scrim', 'data-layer': 'scrim', 'aria-hidden': 'true' });
    scrim.addEventListener('click', function () { closeAll('user'); });
    document.body.appendChild(scrim);
    var s = scrim;
    window.requestAnimationFrame(function () { if (s === scrim) s.classList.add('is-on'); });
  }
  function dropScrim() {
    if (!scrim || stack.length) return;
    var s = scrim;
    scrim = null;
    s.classList.remove('is-on');
    later(function () { if (s.parentNode) s.parentNode.removeChild(s); }, 260);
  }

  function skeleton() {
    var b = h('div', { class: 'drawer-skel', 'aria-hidden': 'true' });
    for (var i = 0; i < 5; i++) b.appendChild(h('span', { class: 'skel-line' }));
    return b;
  }

  function build(d, opts) {
    var titleId = 'drawer-t' + Math.random().toString(36).slice(2, 9);
    var x = h('button', { class: 'x-btn', type: 'button', 'aria-label': 'Close' , text: '\u00d7' });
    var title = h('h2', { class: 'drawer-title', id: titleId, text: opts.title || 'Loading' });
    var kind = h('span', { class: 'label drawer-kind', text: KIND[d.kind] || 'Record' });
    var body = h('div', { class: 'drawer-b', 'aria-busy': 'true', tabindex: '-1' });
    if (stack.length) {
      var under = stack[stack.length - 1];
      var back = h('button', { class: 'drawer-back', type: 'button', text: 'Back to ' + (under.title || KIND[under.kind] || 'the first drawer') });
      back.addEventListener('click', function () { close(d, 'user'); });
      body.appendChild(back);
    }
    body.appendChild(skeleton());
    var link = h('a', { class: 'lnk drawer-page', href: sameSitePath(d.href) ? d.href : '#', text: 'Full page' });
    if (!sameSitePath(d.href)) link.hidden = true;
    var el = h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId, 'data-layer': 'drawer' },
      h('div', { class: 'drawer-h' }, h('div', { class: 'grow' }, kind, title), x),
      body,
      h('div', { class: 'drawer-f' }, h('span', { class: 'drawer-esc' }, h('kbd', { text: 'Esc' }), ' close'), link));
    x.addEventListener('click', function () { close(d, 'user'); });
    el.addEventListener('keydown', function (ev) { if (UNV.layers) UNV.layers.trap(ev, el); });
    d.el = el; d.x = x; d.body = body; d.titleEl = title; d.kindEl = kind; d.link = link;
    return el;
  }

  function fill(d, res) {
    if (!d.el) return;
    var body = d.body;
    var back = body.querySelector('.drawer-back');
    body.textContent = '';
    if (back) body.appendChild(back);
    body.removeAttribute('aria-busy');
    var m = res.meta || {};
    if (m.title) { d.title = m.title.slice(0, 200); d.titleEl.textContent = d.title; }
    else if (!d.title) {
      var h2 = res.frag.querySelector && res.frag.querySelector('h1, h2');
      d.title = h2 ? h2.textContent.trim().slice(0, 200) : (KIND[d.kind] || 'Record');
      d.titleEl.textContent = d.title;
    }
    if (m.kindLabel) d.kindEl.textContent = m.kindLabel.slice(0, 40);
    var href = sameSitePath(m.href) ? m.href : d.href;
    if (sameSitePath(href)) { d.link.setAttribute('href', href); d.link.hidden = false; }
    if (m.pageLabel) d.link.textContent = m.pageLabel.slice(0, 60);
    body.appendChild(res.frag);
  }

  function fail(d) {
    if (!d.el) return;
    var body = d.body;
    var back = body.querySelector('.drawer-back');
    body.textContent = '';
    if (back) body.appendChild(back);
    body.removeAttribute('aria-busy');
    if (!d.title) d.titleEl.textContent = KIND[d.kind] || 'Record';
    var p = h('div', { class: 'drawer-err' }, h('p', { text: 'This record could not be loaded here.' }));
    if (sameSitePath(d.href)) p.appendChild(h('a', { class: 'lnk', href: d.href, text: 'Open the full page' }));
    body.appendChild(p);
  }

  function open(kind, id, opts) {
    opts = opts || {};
    if (!KIND_RX.test(kind || '') || !ID_RX.test(id || '')) return false;
    if (!FRAGMENTS) {
      if (opts.fromHash) writeHash('replace');
      else if (sameSitePath(opts.href)) window.location.assign(opts.href);
      return false;
    }
    var item = { kind: kind, id: id };
    var at = indexOf(item);
    if (at >= 0) {
      /* Already open: pop back to it. */
      while (stack.length > at + 1) close(stack[stack.length - 1], 'silent');
      stack[at].el.classList.remove('is-under');
      focusEl(stack[at].x);
      if (opts.history !== false) writeHash('replace');
      return true;
    }
    var mode = 'push';
    if (stack.length >= MAX) { close(stack[stack.length - 1], 'silent'); mode = 'replace'; }
    if (UNV.receipt && UNV.receipt.close) UNV.receipt.close();

    var d = { kind: kind, id: id, opener: opts.opener || null, href: opts.href || '', title: opts.title || '' };
    ensureScrim();
    stack.forEach(function (o) { o.el.classList.add('is-under'); });
    var el = build(d, opts);
    document.body.appendChild(el);
    stack.push(d);
    d.layer = { el: el, modal: true, kind: 'drawer', close: function (reason) { close(d, reason); } };
    if (UNV.layers) UNV.layers.push(d.layer);
    window.requestAnimationFrame(function () { el.classList.add('is-on'); });
    focusEl(d.x);
    /* History is written once the drawer has something to show, so a link whose fragment
       route is missing leaves no stray entry behind it. */
    function remember() {
      if (opts.history === false || d.pushed) return;
      writeHash(mode);
      d.pushed = true;
    }

    d.ctl = 'AbortController' in window ? new AbortController() : null;
    fetchFragment(kind, id, d.ctl ? d.ctl.signal : undefined).then(function (res) {
      if (stack.indexOf(d) < 0) return;
      if (res.missing) {
        /* The fragment route is not there: the link's own page is the record. */
        var to = d.href;
        close(d, 'silent', true);
        if (opts.fromHash) writeHash('replace');
        else if (sameSitePath(to)) window.location.assign(to);
        else focusEl(d.opener);
        return;
      }
      fill(d, res);
      remember();
    }).catch(function (err) {
      if (err && err.name === 'AbortError') return;
      if (stack.indexOf(d) >= 0) { fail(d); remember(); }
    });
    return true;
  }

  /* reason: 'user' or 'esc' returns focus to the opener; 'silent' does not.
     A drawer the user opened has its own history entry; closing it steps Back, and the
     popstate handler finishes the job, so the history stays in step with the screen. */
  function close(d, reason, noHistory) {
    var i = stack.indexOf(d);
    if (i < 0) return;
    var user = reason === 'user' || reason === 'esc';
    if (user && !noHistory && i === stack.length - 1 && d.pushed && history.state && history.state.unvd === stack.length) {
      d.pendingFocus = true;
      history.back();
      return;
    }
    while (stack.length > i + 1) close(stack[stack.length - 1], 'silent', true);
    stack.splice(i, 1);
    if (d.ctl) { try { d.ctl.abort(); } catch (e) { /* ignore */ } }
    var el = d.el;
    el.classList.remove('is-on');
    later(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 260);
    if (UNV.layers) UNV.layers.remove(d.layer);
    if (stack.length) stack[stack.length - 1].el.classList.remove('is-under');
    dropScrim();
    if (user || d.pendingFocus) {
      if (!noHistory) writeHash('replace');
      var top = stack[stack.length - 1];
      focusEl(d.opener && d.opener.isConnected ? d.opener : (top ? top.x : document.getElementById('main')));
    }
  }

  function closeAll(reason) {
    if (!stack.length) return;
    var n = stack.filter(function (d) { return d.pushed; }).length;
    if (reason === 'user' && n && history.state && history.state.unvd === stack.length) {
      /* Step back over every drawer entry we pushed. */
      stack[0].pendingFocus = true;
      history.go(-n);
      return;
    }
    var first = stack[0];
    while (stack.length) close(stack[stack.length - 1], 'silent', true);
    writeHash('replace');
    focusEl(first.opener);
  }

  /* Bring the stack in line with the hash, without writing history. */
  function reconcile() {
    var want = parseHash(location.hash);
    var p = 0;
    while (p < stack.length && p < want.length && same(stack[p], want[p])) p++;
    var focusTo = null;
    while (stack.length > p) {
      var d = stack[stack.length - 1];
      /* Esc or Close stepped Back, or the browser's Back closed the drawer that had focus. */
      var active = document.activeElement;
      if (d.pendingFocus || (d.el && d.el.contains(active)) || active === document.body) focusTo = d.opener;
      close(d, 'silent', true);
    }
    for (var i = p; i < want.length; i++) {
      open(want[i].kind, want[i].id, { history: false, fromHash: true, href: hrefFor(want[i].kind, want[i].id) });
    }
    var st = history.state && history.state.unvd ? history.state.unvd : 0;
    for (var j = p; j < stack.length; j++) stack[j].pushed = j < st;
    if (focusTo) focusEl(focusTo);
    else if (!stack.length && document.activeElement === document.body) focusEl(document.getElementById('main'));
  }

  /* The page for a kind and id, from the route table the shell embeds, for drawers opened
     from the hash. Only patterns the table has; otherwise no link. */
  var ROUTE_OF = { ip: ['ip', 'key'], session: ['session', 'sid'], campaign: ['campaign', 'cid'],
                   exploit: ['exploit', 'slug'], sensor: ['sensor', 'code'], note: ['note', 'slug'] };
  function hrefFor(kind, id) {
    var opener = document.querySelector('[data-drawer="' + kind + '"][data-id="' + (window.CSS && CSS.escape ? CSS.escape(id) : id) + '"][href]');
    if (opener) return opener.getAttribute('href');
    var table = UNV.routes;
    if (!table && UNV.nav) { UNV.nav(); table = UNV.routes; }
    var spec = ROUTE_OF[kind];
    if (!table || !spec || !table[spec[0]]) return '';
    var path = String(table[spec[0]]);
    if (path.indexOf('{' + spec[1] + '}') < 0) return '';
    return path.replace('{' + spec[1] + '}', encodeURIComponent(id));
  }

  UNV.drawer = {
    open: function (kind, id, opener, opts) {
      opts = opts || {};
      return open(kind, id, { opener: opener || document.activeElement, href: opts.href || (opener && opener.getAttribute && opener.getAttribute('href')) || hrefFor(kind, id), title: opts.title });
    },
    close: function () { var t = stack[stack.length - 1]; if (t) close(t, 'user'); },
    closeAll: function () { closeAll('user'); },
    isOpen: function () { return stack.length > 0; },
    depth: function () { return stack.length; }
  };

  /* ---------- openers ---------- */
  function openFrom(el, ev, opener) {
    var kind = el.getAttribute('data-drawer');
    var id = el.getAttribute('data-id');
    if (!KIND_RX.test(kind || '') || !ID_RX.test(id || '')) return false;
    var href = el.getAttribute('href') || el.getAttribute('data-href') || '';
    var label = (el.getAttribute('data-title') || el.textContent || '').trim().slice(0, 200);
    /* No fragments: a click on the link itself is left to the browser as a plain link. */
    if (!FRAGMENTS && ev && ev.target && ev.target.closest && ev.target.closest('a[href]') === el) return false;
    if (ev) ev.preventDefault();
    return open(kind, id, { opener: opener || el, href: href, title: label });
  }

  document.addEventListener('click', function (ev) {
    if (ev.defaultPrevented || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    var t = ev.target;
    if (!t || !t.closest) return;
    var el = t.closest('[data-drawer][data-id]');
    if (el) { openFrom(el, ev); return; }
    /* A click on a data-jk row, outside any control, opens the row's drawer. */
    var tr = t.closest('[data-jk] tbody tr');
    if (tr && !t.closest('a, button, input, select, textarea, label, summary, [data-rcpt]')) {
      var primary = tr.querySelector('[data-drawer][data-id]');
      if (primary) openFrom(primary, ev);
    }
  });

  /* ---------- J, K and Enter on rows ---------- */
  function rowsOf(tbl) {
    return Array.prototype.filter.call(tbl.querySelectorAll('tbody tr'), function (r) {
      return r.offsetParent !== null || r.getClientRects().length;
    });
  }
  function jk(dir, from) {
    var tbl = from && from.closest ? from.closest('[data-jk]') : null;
    if (!tbl) {
      /* No row has focus: start in the first marked table of the page. */
      if (from && from !== document.body && from.id !== 'main' && !from.closest('main') ) return;
      tbl = document.querySelector('main [data-jk]');
    }
    if (!tbl) return;
    var rows = rowsOf(tbl);
    if (!rows.length) return;
    var cur = rows.indexOf(tbl.querySelector('tr.is-sel'));
    var nx = Math.max(0, Math.min(rows.length - 1, cur < 0 ? 0 : cur + dir));
    rows.forEach(function (r) { r.classList.remove('is-sel'); r.removeAttribute('aria-selected'); });
    var row = rows[nx];
    row.classList.add('is-sel');
    if (!row.hasAttribute('tabindex')) row.setAttribute('tabindex', '-1');
    focusEl(row);
    row.scrollIntoView({ block: 'nearest' });
  }

  document.addEventListener('keydown', function (ev) {
    if (ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var t = ev.target;
    if (typing(t)) return;
    if (UNV.layers && UNV.layers.top() && UNV.layers.top().modal) {
      return;
    }
    if (ev.key === 'Enter') {
      /* Only a row that J or K selected, or that has focus itself. Links handle their own Enter. */
      if (!t || t.tagName !== 'TR' || !t.closest('[data-jk]')) return;
      var primary = t.querySelector('[data-drawer][data-id]');
      ev.preventDefault();
      if (primary) { openFrom(primary, null, t); return; }
      var a = t.querySelector('a[href]');
      if (a && sameSitePath(a.getAttribute('href'))) window.location.assign(a.getAttribute('href'));
      return;
    }
    if (!keysOn() || ev.shiftKey) return;
    var k = ev.key;
    if (k !== 'j' && k !== 'J' && k !== 'k' && k !== 'K') return;
    if (UNV.layers && UNV.layers.top()) return;
    var inTable = t && t.closest && t.closest('[data-jk]');
    if (!inTable && !document.querySelector('main [data-jk]')) return;
    ev.preventDefault();
    jk(k === 'j' || k === 'J' ? 1 : -1, t);
  });

  /* ---------- history ---------- */
  window.addEventListener('popstate', reconcile);
  window.addEventListener('hashchange', reconcile);

  function boot() {
    if (parseHash(location.hash).length) reconcile();
  }
  function whenLayers(fn) {
    if (UNV.layers) { fn(); return; }
    var done = false;
    function go() { if (!done) { done = true; fn(); } }
    document.addEventListener('unv:layers', go, { once: true });
    window.addEventListener('DOMContentLoaded', go, { once: true });
  }
  whenLayers(function () {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true });
    else boot();
  });
})();
