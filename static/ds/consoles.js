/* Uninvited Intel: consoles.js. Enhances /consoles, which the server renders whole
   (uninvited/pages_consoles.py). Load after term.js, which replays each pane.
   Nothing here is needed to read the page. With it:
     - on phones (under 768 px) the picker opens one machine and folds the others to
       their chrome bar (without it, consoles.css does the same with :target);
     - from 768 px each pane gets a Focus button: the pane takes the full width and
       the others fold to their chrome bar; a click on a folded bar focuses it, and
       Esc or "Back to the wall" returns;
     - the choice is kept in the hash as m={machine}, so a link can open on one pane;
     - the recent sessions table can be filtered by machine.
   Words go in through textContent only. No markup is parsed from a string. */
(function () {
  'use strict';

  var PHONE = window.matchMedia('(max-width: 767px)');
  var ID_RX = /^[a-z][a-z0-9-]{0,31}$/;

  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function readHash() {
    var m = /(?:^#|&)m=([a-z][a-z0-9-]{0,31})(?:&|$)/.exec(location.hash) ||
            /^#pane-([a-z][a-z0-9-]{0,31})$/.exec(location.hash);
    return m ? m[1] : null;
  }

  function writeHash(id) {
    var parts = location.hash.replace(/^#/, '').split('&').filter(function (p) {
      return p && p.indexOf('m=') !== 0;
    });
    if (id) parts.unshift('m=' + id);
    var url = location.pathname + location.search + (parts.length ? '#' + parts.join('&') : '');
    try { history.replaceState(history.state, '', url); } catch (e) { /* ignore */ }
  }

  function boot() {
    var wall = document.getElementById('cw-wall');
    if (!wall) return;
    var slots = $$('.cw-slot', wall);
    var ids = slots.map(function (s) { return s.getAttribute('data-m'); });
    var pick = wall.querySelector('.cw-pick');
    var state = { focused: null, picked: null };

    /* ---------- focus mode, from 768 px ---------- */
    var fbtns = {};
    if (slots.length > 1) {
      slots.forEach(function (slot) {
        var id = slot.getAttribute('data-m');
        var bar = slot.querySelector('.term-state');
        if (!bar || !ID_RX.test(id)) return;
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'cw-fbtn';
        b.setAttribute('aria-pressed', 'false');
        b.textContent = 'Focus';
        b.title = 'Give this pane the full width';
        b.addEventListener('click', function () { focus(state.focused === id ? null : id); });
        bar.insertBefore(b, bar.firstChild);
        fbtns[id] = b;
      });
    }

    function scrollToEnd(slot) {
      var screen = slot && slot.querySelector('.term-screen');
      if (screen) screen.scrollTop = screen.scrollHeight;
    }

    function focus(id) {
      if (id && ids.indexOf(id) < 0) id = null;
      state.focused = id;
      wall.classList.toggle('is-focus', !!id);
      slots.forEach(function (slot) {
        var sid = slot.getAttribute('data-m');
        slot.classList.toggle('is-focused', sid === id);
        slot.classList.toggle('is-min', !!id && sid !== id);
        var b = fbtns[sid];
        if (b) {
          b.setAttribute('aria-pressed', String(sid === id));
          b.textContent = sid === id ? 'Back to the wall' : 'Focus';
        }
      });
      if (id) scrollToEnd(wall.querySelector('.cw-slot[data-m="' + id + '"]'));
      writeHash(id);
    }

    /* a folded pane opens on a click anywhere on its chrome */
    wall.addEventListener('click', function (ev) {
      var slot = ev.target.closest('.cw-slot.is-min');
      if (slot && !ev.target.closest('a, button, select')) focus(slot.getAttribute('data-m'));
    });
    document.addEventListener('keydown', function (ev) {
      if (ev.key !== 'Escape' || ev.defaultPrevented || !state.focused || PHONE.matches) return;
      if (document.querySelector('[aria-modal="true"]:not([hidden])')) return;
      var was = state.focused;
      focus(null);
      if (fbtns[was]) fbtns[was].focus();
    });

    /* ---------- the phone picker ----------
       The server renders it as links to each pane, and on phones consoles.css shows only the
       lead pane's screen, the others folded to their chrome bar (a link opens one by :target).
       Here a tap opens that pane and folds the rest, in place, so nothing below moves. */
    var pbtns = pick ? $$('a[data-pick]', pick) : [];
    function show(id) {
      if (ids.indexOf(id) < 0) id = ids[0];
      state.picked = id;
      slots.forEach(function (slot) {
        var on = slot.getAttribute('data-m') === id;
        slot.classList.toggle('is-on', on);
        slot.classList.toggle('is-off', !on);
      });
      pbtns.forEach(function (b) {
        if (b.getAttribute('data-pick') === id) b.setAttribute('aria-current', 'true');
        else b.removeAttribute('aria-current');
      });
    }
    pbtns.forEach(function (b) {
      b.addEventListener('click', function (ev) {
        if (!PHONE.matches) return;
        ev.preventDefault();
        var id = b.getAttribute('data-pick');
        show(id);
        writeHash(id);
      });
    });
    /* a folded pane opens on a tap on its chrome bar, on phones */
    wall.addEventListener('click', function (ev) {
      if (!PHONE.matches || !wall.classList.contains('is-picked')) return;
      var slot = ev.target.closest('.cw-slot.is-off');
      if (!slot || ev.target.closest('a, button, select')) return;
      var id = slot.getAttribute('data-m');
      show(id);
      writeHash(id);
    });

    function layout() {
      var phone = PHONE.matches && pbtns.length > 1;
      wall.classList.toggle('is-picked', phone);
      var want = readHash();
      if (phone) {
        if (state.focused) {
          var f = state.focused;
          focus(null);
          want = f;
        }
        show(want || state.picked || ids[0]);
      } else if (want && want !== state.focused) {
        focus(want);
      }
    }
    if (PHONE.addEventListener) PHONE.addEventListener('change', layout);
    else if (PHONE.addListener) PHONE.addListener(layout);
    window.addEventListener('hashchange', function () {
      var want = readHash();
      if (PHONE.matches && pbtns.length > 1) show(want || ids[0]);
      else if (want !== state.focused) focus(want);
    });
    layout();

    /* ---------- the recent sessions filter ---------- */
    var seg = document.getElementById('cw-rec-seg');
    var table = document.getElementById('cw-tbl');
    if (seg && table) {
      var rows = $$('tbody tr[data-m]', table);
      var fbs = $$('button[data-filter]', seg);
      fbs.forEach(function (b) {
        b.addEventListener('click', function () {
          var k = b.getAttribute('data-filter');
          rows.forEach(function (r) { r.hidden = k !== 'all' && r.getAttribute('data-m') !== k; });
          fbs.forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); });
        });
      });
      seg.hidden = false;
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
