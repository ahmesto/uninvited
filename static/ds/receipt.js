/* Uninvited Intel: receipt.js. The receipt popover (audit M21, DESIGN "Receipts").
   Load after keys.js.

   Any element with data-rcpt="key" is a receipted number: overlays.css gives it the dotted
   underline. Click, Enter or Space opens a compact, non-modal popover with what the number
   counts: definition, window, unit, as of, sensor, source and limit, and a link to
   /trust/receipts#rc-key. The best markup is a link, which also works with JS off:
     <a class="rcpt-n" data-rcpt="events24" href="/trust/receipts#rc-events24">126,926</a>
   A span works too; this script gives it role=button and a tab stop.

   Optional context, read from the element or its nearest ancestor that has it:
     data-asof="2026-12-14T10:22:00Z" (ISO 8601 or epoch seconds), data-sensor="m1".
   A row with no value is left out rather than guessed.

   The registry comes from GET /api/receipts, fetched once per page and cached. Accepted
   shapes: {receipts: {key: {...}}, merged: {old: new}} (receipts.as_json) or a bare
   {key: {title, definition, window, source, limit, unit}}.

   The popover is inserted right after its trigger, so Tab moves from the number into it
   and on into the page; it closes when focus leaves both, on a click elsewhere, and on Esc
   (through the shared layer stack), which returns focus to the number. Text only, through
   textContent; placement through the CSSOM. */
(function () {
  'use strict';

  var UNV = window.UNV = window.UNV || {};
  var API = '/api/receipts';
  var PAGE = '/trust/receipts';
  var KEY_RX = /^[a-z][A-Za-z0-9]{1,31}$/;
  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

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

  /* ---------- the registry, fetched once ---------- */
  var registry = null;   // a Promise of {receipts, merged, page}

  function load() {
    if (registry) return registry;
    registry = window.fetch(API, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (res) {
        if (!res.ok) throw new Error('status ' + res.status);
        return res.json();
      })
      .then(function (data) {
        if (!data || typeof data !== 'object') throw new Error('shape');
        var receipts = data.receipts && typeof data.receipts === 'object' ? data.receipts : data;
        var merged = data.merged && typeof data.merged === 'object' ? data.merged : {};
        var page = typeof data.page === 'string' && data.page.charAt(0) === '/' ? data.page : PAGE;
        return { receipts: receipts, merged: merged, page: page };
      })
      .catch(function () {
        registry = null;   // try again on the next open
        return null;
      });
    return registry;
  }
  UNV.receipts = { load: load };

  function lookup(reg, key) {
    if (!reg) return null;
    var k = Object.prototype.hasOwnProperty.call(reg.merged, key) ? reg.merged[key] : key;
    var r = Object.prototype.hasOwnProperty.call(reg.receipts, k) ? reg.receipts[k] : null;
    return r && typeof r === 'object' ? { key: k, r: r } : null;
  }

  function pageHref(reg, key) {
    var base = (reg && reg.page) || PAGE;
    return base + '#rc-' + key;
  }

  function sameSitePath(href) {
    return typeof href === 'string' && href.charAt(0) === '/' && href.charAt(1) !== '/' && href.charAt(1) !== '\\';
  }

  /* ---------- context from the page ---------- */
  function ctx(el, attr) {
    var n = el.closest('[' + attr + ']');
    var v = n ? n.getAttribute(attr) : null;
    if (!v) {
      var any = document.querySelector('main [' + attr + '], body[' + attr + ']');
      v = any ? any.getAttribute(attr) : null;
    }
    return v ? String(v).trim() : '';
  }

  function pad(n) { return n < 10 ? '0' + n : String(n); }
  function fmtAsof(v) {
    if (!v) return '';
    var d = null;
    if (/^\d{9,11}(\.\d+)?$/.test(v)) d = new Date(parseFloat(v) * 1000);
    else if (/^\d{4}-\d{2}-\d{2}T/.test(v)) d = new Date(v);
    if (!d || isNaN(d.getTime())) return v.slice(0, 80);
    return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ' UTC, ' +
      d.getUTCDate() + ' ' + MONTHS[d.getUTCMonth()] + ' ' + d.getUTCFullYear();
  }

  /* ---------- triggers ---------- */
  function validKey(el) {
    var k = el.getAttribute('data-rcpt') || '';
    return KEY_RX.test(k) ? k : '';
  }

  var seq = 0;
  function enhance(el) {
    if (el.hasAttribute('data-rcpt-on')) return;
    el.setAttribute('data-rcpt-on', '');
    var native = el.tagName === 'BUTTON' || (el.tagName === 'A' && el.hasAttribute('href'));
    if (!native) {
      el.setAttribute('role', 'button');
      el.setAttribute('tabindex', '0');
    }
    if (!el.id) el.id = 'rcpt-t' + (++seq);
    el.setAttribute('aria-haspopup', 'dialog');
    el.setAttribute('aria-expanded', 'false');
    if (!el.hasAttribute('aria-label') && !el.hasAttribute('aria-describedby')) {
      el.setAttribute('aria-describedby', hint().id);
    }
  }

  var hintEl = null;
  function hint() {
    if (!hintEl) {
      hintEl = h('span', { id: 'rcpt-hint', class: 'sr-only', 'data-layer-skip': '', text: 'Opens how this number is counted' });
      document.body.appendChild(hintEl);
    }
    return hintEl;
  }

  function enhanceAll(scope) {
    (scope || document).querySelectorAll('[data-rcpt]').forEach(enhance);
  }

  /* ---------- the popover ---------- */
  var cur = null;   // {el, pop, layer, ctl}

  function row(dl, label, value, mono) {
    if (!value) return;
    dl.appendChild(h('dt', { text: label }));
    var dd = h('dd');
    if (mono) dd.appendChild(h('code', { text: value }));
    else dd.textContent = value;
    dl.appendChild(dd);
  }

  function fill(pop, el, key, reg) {
    var found = lookup(reg, key);
    var body = pop.querySelector('.rcpt-b');
    var title = pop.querySelector('.rcpt-h b');
    body.textContent = '';
    body.removeAttribute('aria-busy');
    var link = pop.querySelector('.rcpt-f a');
    if (!reg) {
      title.textContent = 'Receipt';
      body.appendChild(h('p', { class: 'rcpt-msg', text: 'The receipt could not be loaded. The receipts page has every definition.' }));
      link.setAttribute('href', pageHref(null, key));
      return;
    }
    if (!found) {
      title.textContent = 'Receipt';
      body.appendChild(h('p', { class: 'rcpt-msg', text: 'No receipt is recorded under this name.' }));
      link.setAttribute('href', reg.page || PAGE);
      return;
    }
    var r = found.r;
    title.textContent = String(r.title || 'Receipt');
    pop.setAttribute('aria-label', 'Receipt: ' + title.textContent);
    var dl = h('dl', { class: 'dl' });
    row(dl, 'Definition', r.definition);
    row(dl, 'Window', r.window);
    row(dl, 'Counted in', r.unit);
    row(dl, 'As of', fmtAsof(ctx(el, 'data-asof')));
    row(dl, 'Sensor', ctx(el, 'data-sensor'));
    row(dl, 'Source', r.source, true);
    row(dl, 'Limit', r.limit);
    body.appendChild(dl);
    link.setAttribute('href', sameSitePath(r.href) ? r.href : pageHref(reg, found.key));
  }

  function place() {
    if (!cur) return;
    var b = cur.el.getBoundingClientRect();
    var pop = cur.pop;
    var vw = document.documentElement.clientWidth;
    var vh = window.innerHeight;
    var w = pop.offsetWidth, ht = pop.offsetHeight;
    var x = Math.min(Math.max(12, b.left), vw - w - 12);
    var y = b.bottom + 8;
    if (y + ht + 12 > vh && b.top - ht - 8 > 12) y = b.top - ht - 8;
    pop.style.setProperty('left', Math.round(Math.max(12, x)) + 'px');
    pop.style.setProperty('top', Math.round(y) + 'px');
  }

  var raf = 0;
  function schedulePlace() {
    if (raf) return;
    raf = window.requestAnimationFrame(function () { raf = 0; place(); });
  }

  function close(reason) {
    if (!cur) return null;
    var c = cur;
    cur = null;
    if (c.pop.parentNode) c.pop.parentNode.removeChild(c.pop);
    c.el.setAttribute('aria-expanded', 'false');
    c.el.removeAttribute('aria-controls');
    window.removeEventListener('scroll', schedulePlace, true);
    window.removeEventListener('resize', schedulePlace);
    if (UNV.layers) UNV.layers.remove(c.layer);
    if (reason === 'esc' || reason === 'user') {
      try { c.el.focus({ preventScroll: true }); } catch (e) { c.el.focus(); }
    }
    return c.el;
  }

  function open(el) {
    var key = validKey(el);
    if (!key) return;
    if (cur && cur.el === el) { close('user'); return; }
    close('silent');
    enhance(el);

    var id = 'rcpt-p' + (++seq);
    var x = h('button', { class: 'x-btn', type: 'button', 'aria-label': 'Close receipt', text: '\u00d7' });
    var pop = h('div', { class: 'rcpt', id: id, role: 'dialog', 'aria-label': 'Receipt' },
      h('div', { class: 'rcpt-h' }, h('span', { class: 'rcpt-i', 'aria-hidden': 'true', text: 'i' }), h('b', { text: 'Receipt' }), x),
      h('div', { class: 'rcpt-b', 'aria-busy': 'true' }, h('p', { class: 'rcpt-msg', text: 'Loading the receipt.' })),
      h('div', { class: 'rcpt-f' }, h('a', { href: pageHref(null, key), text: 'All receipts and the method' })));

    el.insertAdjacentElement('afterend', pop);
    el.setAttribute('aria-expanded', 'true');
    el.setAttribute('aria-controls', id);

    var layer = { el: pop, modal: false, kind: 'receipt', close: function (reason) { close(reason); } };
    cur = { el: el, pop: pop, layer: layer };
    if (UNV.layers) UNV.layers.push(layer);

    x.addEventListener('click', function () { close('user'); });
    pop.addEventListener('focusout', onFocusOut);
    window.addEventListener('scroll', schedulePlace, true);
    window.addEventListener('resize', schedulePlace);
    place();

    var mine = cur;
    load().then(function (reg) {
      if (cur !== mine) return;
      fill(pop, el, key, reg);
      place();
    });
  }

  function onFocusOut(ev) {
    if (!cur) return;
    var to = ev.relatedTarget;
    if (!to) return;   // focus went to the window or nowhere: keep it open
    if (to === cur.el || cur.pop.contains(to)) return;
    close('silent');
  }

  UNV.receipt = { open: open, close: function () { return close('silent'); }, enhance: enhanceAll };

  /* ---------- events ---------- */
  document.addEventListener('click', function (ev) {
    var t = ev.target;
    if (!t || !t.closest) return;
    if (cur && cur.pop.contains(t)) {
      /* A number inside a link or a button: clicks in the popover must not reach it. */
      var outer = cur.pop.parentElement && cur.pop.parentElement.closest('a[href], button');
      if (outer && !t.closest('.rcpt a[href], .rcpt button')) ev.preventDefault();
      ev.stopPropagation();
      return;
    }
    var el = t.closest('[data-rcpt]');
    if (el && validKey(el)) {
      if (el.tagName === 'A' && (ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey)) {
        close('silent');
        return;   // a modified click follows the link to the receipts page
      }
      ev.preventDefault();
      open(el);
      return;
    }
    if (cur) close('silent');
  });

  document.addEventListener('keydown', function (ev) {
    if (ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    var t = ev.target;
    if (!t || !t.hasAttribute || !t.hasAttribute('data-rcpt')) return;
    if (t.tagName === 'BUTTON' || (t.tagName === 'A' && t.hasAttribute('href'))) return;   // native activation clicks
    if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') {
      ev.preventDefault();
      open(t);
    }
  });

  document.addEventListener('focusout', function (ev) {
    if (!cur || ev.target !== cur.el) return;
    var to = ev.relatedTarget;
    if (to && to !== cur.el && !cur.pop.contains(to)) close('silent');
  });

  function boot() {
    enhanceAll(document);
    /* Drawers and other late content: enhance receipts as they arrive. */
    if ('MutationObserver' in window) {
      new MutationObserver(function (list) {
        list.forEach(function (m) {
          m.addedNodes.forEach(function (n) {
            if (n.nodeType !== 1) return;
            if (n.hasAttribute('data-rcpt')) enhance(n);
            if (n.querySelectorAll) n.querySelectorAll('[data-rcpt]').forEach(enhance);
          });
        });
      }).observe(document.body, { childList: true, subtree: true });
    }
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
