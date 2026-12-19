/* Uninvited Intel: chrome.js. Enhancements to the server-rendered shell.
   Nothing here is needed to read or navigate a page; with it:
     - the fold button and the [ key fold or open the sidebar (from 1041 px) and
       remember the choice in the first-party cookie unv_rail, which the server
       reads to render the next page already folded or open;
     - a tooltip names each icon on the folded rail, on hover and on focus;
     - the phone Menu sheet closes with Esc, and the page behind it is inert.
   No markup is ever parsed from a string and no code from text: words go in
   through textContent, and the tooltip is placed through the CSSOM. */
(function () {
  'use strict';

  var root = document.documentElement;

  /* Links written when the dashboard was the home page (/#intel, /#use-api, /#ip=...) still
     arrive at /. Each old view now has its own page, so send the link to the page that holds it:
     an address to its visitor page (/ip/{address} answers 301 to the key page, or 404), the API
     notes to /data#api. Only the dashboard's own view names move; the home page has none of them. */
  var LEGACY = /^#(?:(live|intel|use|build|feed|method|about)(-[a-z0-9-]{1,40})?|ip=([0-9A-Fa-f.:%]{2,64}))$/;
  var LEGACY_TO = { live: '/live', intel: '/intel', use: '/data', feed: '/data', method: '/trust',
                    about: '/about', build: '/about' };
  function legacyTarget(hash) {
    var m = LEGACY.exec(hash);
    if (!m) return null;
    if (m[3]) {
      var addr = m[3];
      try { addr = decodeURIComponent(addr); } catch (e) { return null; }
      return '/ip/' + encodeURIComponent(addr);
    }
    if (m[1] === 'use' && m[2] === '-api') return '/data#api';
    return LEGACY_TO[m[1]];
  }
  function legacy() {
    if (location.pathname !== '/') return false;
    var to = legacyTarget(location.hash);
    if (!to) return false;
    location.replace(to);
    return true;
  }
  if (legacy()) return;
  window.addEventListener('hashchange', legacy);

  root.classList.add('js');

  var COOKIE = 'unv_rail';
  var YEAR = 31536000;
  var FOLD_FROM = window.matchMedia('(min-width: 1041px)');
  var PHONE = window.matchMedia('(max-width: 767px)');

  function typing(t) {
    if (!t || t === document.body) return false;
    if (t.isContentEditable) return true;
    var tag = t.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
  }

  function boot() {
    var side = document.getElementById('side');
    var fold = side ? side.querySelector('.side-fold') : null;
    var frame = document.querySelector('.frame');

    /* ---------- the rail ---------- */
    /* The same rule as shell.css, worked out from the width and the class rather than
       measured, so it is right during the fold transition too. */
    var WIDE = window.matchMedia('(min-width: 1280px)');
    var SIDE_FROM = window.matchMedia('(min-width: 768px)');
    function isRail() {
      if (!side || !SIDE_FROM.matches) return false;
      if (!FOLD_FROM.matches) return true;
      if (WIDE.matches) return root.classList.contains('side-rail');
      return !root.classList.contains('side-open');
    }

    function syncFold() {
      if (!fold) return;
      var rail = isRail();
      fold.setAttribute('aria-expanded', String(!rail));
      fold.setAttribute('aria-label', rail ? 'Expand sidebar' : 'Collapse sidebar');
      fold.setAttribute('data-tip', rail ? 'Expand  [' : 'Collapse  [');
    }

    function writeCookie(rail) {
      var c = COOKIE + '=' + (rail ? '1' : '0') + '; path=/; max-age=' + YEAR + '; SameSite=Lax';
      if (location.protocol === 'https:') c += '; Secure';
      document.cookie = c;
    }

    function setRail(rail) {
      root.classList.remove('side-rail', 'side-open');
      root.classList.add(rail ? 'side-rail' : 'side-open');
      writeCookie(rail);
      hideTip();
      syncFold();
    }

    function toggle() {
      if (!side || !FOLD_FROM.matches) return;
      setRail(!isRail());
    }

    if (fold) fold.addEventListener('click', toggle);

    /* ---------- rail tooltips ---------- */
    var tip = null;
    function hideTip() {
      if (tip && tip.parentNode) tip.parentNode.removeChild(tip);
      tip = null;
    }
    function showTip(el) {
      var label = el.getAttribute('data-tip');
      if (!label) return;
      if (!isRail() && el !== fold) return;
      hideTip();
      var r = el.getBoundingClientRect();
      tip = document.createElement('div');
      tip.className = 'side-tip';
      tip.setAttribute('role', 'tooltip');
      tip.textContent = label;
      tip.style.setProperty('left', Math.round(r.right + 10) + 'px');
      tip.style.setProperty('top', Math.round(r.top + r.height / 2) + 'px');
      document.body.appendChild(tip);
    }

    if (side) {
      side.addEventListener('mouseover', function (ev) {
        var el = ev.target.closest ? ev.target.closest('[data-tip]') : null;
        if (el && side.contains(el)) showTip(el); else hideTip();
      });
      side.addEventListener('mouseleave', hideTip);
      side.addEventListener('focusin', function (ev) {
        var el = ev.target.closest ? ev.target.closest('[data-tip]') : null;
        if (el && side.contains(el)) showTip(el);
      });
      side.addEventListener('focusout', hideTip);
      side.addEventListener('scroll', hideTip, { passive: true });
    }
    window.addEventListener('resize', hideTip, { passive: true });

    /* ---------- the phone Menu sheet ---------- */
    var menu = document.querySelector('.pbar .mnav');
    function setInert(on) {
      if (frame) {
        if (on) frame.setAttribute('inert', ''); else frame.removeAttribute('inert');
      }
    }
    if (menu) {
      menu.addEventListener('toggle', function () { setInert(menu.open && PHONE.matches); });
    }
    function closeMenu(refocus) {
      if (!menu || !menu.open) return false;
      menu.open = false;
      setInert(false);
      if (refocus) {
        var s = menu.querySelector('summary');
        if (s) s.focus();
      }
      return true;
    }
    function onPhoneChange() { if (!PHONE.matches) closeMenu(false); }
    if (PHONE.addEventListener) PHONE.addEventListener('change', onPhoneChange);
    else if (PHONE.addListener) PHONE.addListener(onPhoneChange);

    /* ---------- keys ---------- */
    document.addEventListener('keydown', function (ev) {
      if (ev.defaultPrevented) return;
      if (ev.key === 'Escape') {
        if (tip) { hideTip(); return; }
        if (closeMenu(true)) ev.preventDefault();
        return;
      }
      if (ev.key !== '[') return;
      if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey || ev.repeat) return;
      if (typing(ev.target)) return;
      if (!FOLD_FROM.matches) return;
      ev.preventDefault();
      toggle();
    });

    function onWidth() { hideTip(); syncFold(); }
    [FOLD_FROM, WIDE, SIDE_FROM].forEach(function (mq) {
      if (mq.addEventListener) mq.addEventListener('change', onWidth);
      else if (mq.addListener) mq.addListener(onWidth);
    });

    syncFold();
    bootShellNow(frame);
  }

  /* ---------- visitor in the shell ---------- */
  /* /api/shell-now answers from the same cached build as the console, so asking costs the server
     almost nothing. It is asked every 20 seconds while the tab is visible (every 5 while a visitor
     is on and the home page band is showing the commands), not at all while it is hidden, and no more
     after an error. The answer goes to the pill here and, as a "shell:now" event, to the home page band.
     The live page shows the console itself, so it has no pill; neither does a page with the band. */
  var SHELL_NOW = '/api/shell-now';
  function bootShellNow(frame) {
    if (!window.fetch || !frame) return;
    var band = document.querySelector('[data-shell-now]');
    var wantPill = !band && location.pathname !== '/live';
    var pill = null, timer = null, stopped = false, busy = false, live = false;

    function showPill(on) {
      if (!wantPill) return;
      if (on && !pill) {
        pill = document.createElement('a');
        pill.className = 'shellnow';
        pill.href = '/live';
        var dot = document.createElement('span');
        dot.className = 'shellnow-dot';
        dot.setAttribute('aria-hidden', 'true');
        var t = document.createElement('span');
        t.textContent = 'Visitor in the shell';
        pill.appendChild(dot);
        pill.appendChild(t);
        pill.setAttribute('aria-label', 'A visitor is on a decoy shell now. Watch it live.');
        frame.appendChild(pill);
      } else if (!on && pill) {
        if (pill.parentNode) pill.parentNode.removeChild(pill);
        pill = null;
      }
    }

    function schedule(ms) {
      if (timer) clearTimeout(timer);
      timer = null;
      if (stopped || document.hidden) return;
      timer = setTimeout(ask, ms);
    }

    function ask() {
      timer = null;
      if (stopped || busy || document.hidden) return;
      busy = true;
      fetch(SHELL_NOW, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
        .then(function (r) {
          if (r.status === 503) return 'busy';
          if (!r.ok) throw new Error('shell-now ' + r.status);
          return r.json();
        })
        .then(function (d) {
          busy = false;
          if (d === 'busy') { schedule(60000); return; }
          if (!d || typeof d.live !== 'boolean') throw new Error('shell-now shape');
          live = d.live;
          showPill(live);
          document.documentElement.classList.toggle('intruder-on', live);
          try { document.dispatchEvent(new CustomEvent('shell:now', { detail: d })); } catch (e) { /* old browser */ }
          schedule(live && band ? 5000 : 20000);
        })
        .catch(function () {
          busy = false;
          stopped = true;
          showPill(false);
          document.documentElement.classList.remove('intruder-on');
        });
    }

    document.addEventListener('visibilitychange', function () {
      if (document.hidden) { if (timer) clearTimeout(timer); timer = null; }
      else if (!stopped && !timer) ask();
    });
    ask();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
