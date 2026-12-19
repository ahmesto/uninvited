/* Uninvited Intel: term.js. Enhances the terminal panes that uninvited/term.py renders.
   The server already put the final transcript in the page; nothing here is needed to read it.
   With this script:
     - a pane with data-replay="auto" replays its rows in recorded order, at the recorded
       spacing (data-ts), once it is at least 40% on screen (audit M4). It pauses when it
       leaves the screen, when the tab is hidden and while the page is paused (the class
       is-paused on <html>, or the unv:pause event), and resumes on return;
     - under prefers-reduced-motion the final transcript stays as it is;
     - the foot gets Pause or Play, an amber scrubber (one tick per line, steps as bands,
       arrow keys, Home and End) and Replay again;
     - the steps list (ol.chapters[data-term="{pane id}"]) becomes buttons: click, Enter or
       Space shows the whole session and lights up that step's lines; again to clear.
   Words go in through textContent only. Positions are set through the CSSOM. No markup
   is ever parsed from a string.

   API, on window.UNV.term:
     initTerm(el, opts) -> api, idempotent (a second call returns the same api and adds
       opts.onStep / opts.onDone as listeners). opts: {delay, sameSecond, maxGap,
       scrubber, onStep(i, n), onDone()}.
     get(el) -> api or null; initAll(root) inits every .term[data-replay="auto"] in root.
     api: {el, n, index(), playing(), play(), stop(), seek(i), highlight(from, to),
       pick(k), on(name, fn)}. seek(i) shows the first i rows; highlight(null) clears.
   Events dispatched on the .term element: term:step {detail: {i, n}}, term:done. */
(function () {
  'use strict';

  var UNV = window.UNV = window.UNV || {};
  if (UNV.term) return;

  var root = document.documentElement;
  var reduced = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : { matches: false };
  var registry = typeof WeakMap === 'function' ? new WeakMap() : null;
  var all = [];

  function globalPaused() { return root.classList.contains('is-paused') || root.classList.contains('paused'); }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function fmt(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }

  function get(pane) {
    if (!pane) return null;
    if (registry) return registry.get(pane) || null;
    for (var i = 0; i < all.length; i++) if (all[i].el === pane) return all[i];
    return null;
  }

  function initTerm(pane, opts) {
    opts = opts || {};
    var have = get(pane);
    if (have) {
      if (opts.onStep) have.on('step', opts.onStep);
      if (opts.onDone) have.on('done', opts.onDone);
      return have;
    }

    var screen = pane.querySelector('.term-screen');
    var box = pane.querySelector('.term-lines');
    var rows = box ? Array.prototype.slice.call(box.querySelectorAll(':scope > .tl[data-i]')) : [];
    var n = rows.length;
    var ts = rows.map(function (r) { var v = parseFloat(r.getAttribute('data-ts')); return isFinite(v) ? v : NaN; });
    var ctl = pane.querySelector('.term-ctl');
    var posEl = pane.querySelector('.term-pos');
    var live = pane.querySelector('.term-live');
    var mode = pane.getAttribute('data-replay') || 'off';
    var same = opts.sameSecond || 340, cap = opts.maxGap || 2400, delay = opts.delay == null ? 700 : opts.delay;
    var wantScrub = opts.scrubber !== false && pane.getAttribute('data-scrub') !== '0';
    /* data-replay-from="half" (or a line count): an auto replay opens with that many rows already
       shown and types the rest, so the first look is a filled screen. Without it the replay starts empty. */
    var fromAttr = pane.getAttribute('data-replay-from');
    var openAt = fromAttr === 'half' ? Math.floor(n / 2) : parseInt(fromAttr, 10);
    openAt = isFinite(openAt) ? Math.max(0, Math.min(n - 1, openAt)) : 0;

    var i = n;                 /* rows shown; the server rendered all of them */
    var playing = false;       /* the user's intent: play when allowed */
    var timer = null;
    var inView = false, hidden = document.hidden;
    var picked = -1;
    var listeners = { step: [], done: [] };
    if (opts.onStep) listeners.step.push(opts.onStep);
    if (opts.onDone) listeners.done.push(opts.onDone);

    /* ---------- steps ---------- */
    var list = null;
    if (pane.id) {
      var lists = document.querySelectorAll('ol.chapters[data-term]');
      for (var q = 0; q < lists.length; q++) if (lists[q].getAttribute('data-term') === pane.id) { list = lists[q]; break; }
    }
    var steps = list ? Array.prototype.slice.call(list.querySelectorAll(':scope > li[data-from][data-to]')).map(function (li) {
      return { li: li, from: parseInt(li.getAttribute('data-from'), 10), to: parseInt(li.getAttribute('data-to'), 10) };
    }).filter(function (s) { return isFinite(s.from) && isFinite(s.to) && s.from <= s.to && s.from < n; }) : [];

    steps.forEach(function (s, k) {
      var li = s.li;
      li.setAttribute('role', 'button');
      li.setAttribute('tabindex', '0');
      li.setAttribute('aria-pressed', 'false');
      if (screen && screen.id) li.setAttribute('aria-controls', screen.id);
      li.title = 'Show these lines in the replay';
      li.addEventListener('click', function () { pick(k); });
      li.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') { ev.preventDefault(); pick(k); }
      });
    });

    /* ---------- controls ---------- */
    var playBtn = null, again = null, scrub = null, head = null, ticks = [], bands = [];
    if (ctl && n && mode !== 'off') {
      playBtn = el('button', 'term-btn term-play');
      playBtn.type = 'button';
      ctl.appendChild(playBtn);
      if (wantScrub) {
        var track = el('div', 'scrub-track');
        bands = steps.map(function (s) {
          var b = el('span', 'scrub-band');
          b.style.setProperty('left', (100 * s.from / n) + '%');
          b.style.setProperty('width', (100 * (Math.min(s.to, n - 1) - s.from + 1) / n) + '%');
          track.appendChild(b);
          return b;
        });
        ticks = rows.map(function (r, j) {
          var t = el('span', 'scrub-tick' + (r.classList.contains('tl-cmd') ? ' is-cmd' : ''));
          t.style.setProperty('left', (100 * (j + 0.5) / n) + '%');
          track.appendChild(t);
          return t;
        });
        head = el('span', 'scrub-head');
        track.appendChild(head);
        scrub = el('div', 'scrub');
        scrub.setAttribute('role', 'slider');
        scrub.setAttribute('tabindex', '0');
        scrub.setAttribute('aria-label', 'Replay position, by line');
        scrub.setAttribute('aria-valuemin', '0');
        scrub.setAttribute('aria-valuemax', String(n));
        scrub.appendChild(track);
        ctl.appendChild(scrub);
        track.addEventListener('click', function (ev) {
          var b = track.getBoundingClientRect();
          if (!b.width) return;
          clearPick();
          stop();
          seek(Math.round(Math.max(0, Math.min(1, (ev.clientX - b.left) / b.width)) * n));
        });
        scrub.addEventListener('keydown', function (ev) {
          var to = null;
          if (ev.key === 'ArrowRight' || ev.key === 'ArrowUp') to = Math.min(n, i + 1);
          else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowDown') to = Math.max(0, i - 1);
          else if (ev.key === 'PageUp') to = Math.min(n, i + 10);
          else if (ev.key === 'PageDown') to = Math.max(0, i - 10);
          else if (ev.key === 'Home') to = 0;
          else if (ev.key === 'End') to = n;
          if (to === null) return;
          ev.preventDefault();
          clearPick();
          stop();
          seek(to);
        });
      }
      again = el('button', 'term-btn term-again', 'Replay again');
      again.type = 'button';
      again.hidden = true;
      if (posEl && posEl.parentNode) posEl.parentNode.insertBefore(again, posEl.nextSibling);
      else ctl.appendChild(again);
      playBtn.addEventListener('click', function () {
        if (playing) { stop(); }
        else {
          clearPick();
          if (globalPaused()) {
            root.classList.remove('is-paused');
            root.classList.remove('paused');
            document.dispatchEvent(new CustomEvent('unv:pause', { detail: { paused: false } }));
          }
          play();
        }
      });
      again.addEventListener('click', function () { clearPick(); seek(0); play(); });
    }

    /* ---------- drawing ---------- */
    function caret(on) {
      var c = box ? box.querySelector('.tl-caret') : null;
      if (c) c.parentNode.removeChild(c);
      if (on && i > 0) {
        var k = el('span', 'tl-caret');
        k.setAttribute('aria-hidden', 'true');
        rows[i - 1].appendChild(k);
      }
    }

    function paintRows(fresh) {
      for (var j = 0; j < n; j++) {
        rows[j].classList.toggle('is-future', j >= i);
        rows[j].classList.toggle('tl-new', fresh && j === i - 1);
      }
    }

    function paintControls() {
      if (posEl) posEl.textContent = (i >= n && !playing ? fmt(n) + ' line' + (n === 1 ? '' : 's') : fmt(i) + ' of ' + fmt(n) + ' lines');
      if (playBtn) {
        playBtn.textContent = playing ? 'Pause' : 'Play';
        playBtn.setAttribute('aria-label', playing ? 'Pause the replay' : 'Play the replay');
        playBtn.hidden = !playing && i >= n;
      }
      if (again) {
        again.hidden = playing || i < n || (reduced.matches && picked < 0 && !replayed);
        again.textContent = replayed || picked > -1 ? 'Replay again' : 'Replay';
      }
      if (scrub) {
        scrub.setAttribute('aria-valuenow', String(i));
        scrub.setAttribute('aria-valuetext', fmt(i) + ' of ' + fmt(n) + ' lines');
        head.style.setProperty('left', (100 * i / n) + '%');
        for (var j = 0; j < ticks.length; j++) ticks[j].classList.toggle('is-past', j < i);
      }
    }

    function paintSteps() {
      var cur = i - 1;
      steps.forEach(function (s, k) {
        var on, done;
        if (picked > -1) { on = k === picked; done = false; }
        else { on = (playing || i < n) && cur >= s.from && cur <= s.to; done = !on && cur > s.to && (playing || i < n); }
        s.li.classList.toggle('is-on', on);
        s.li.classList.toggle('is-done', done);
        s.li.classList.toggle('is-picked', k === picked);
        s.li.setAttribute('aria-pressed', k === picked ? 'true' : 'false');
        if (bands[k]) bands[k].classList.toggle('is-on', on);
      });
      if (list) list.classList.toggle('has-pick', picked > -1);
    }

    function emit(name, detail) {
      listeners[name].forEach(function (fn) { try { fn(detail && detail.i, detail && detail.n); } catch (e) { /* a listener's error stays its own */ } });
      pane.dispatchEvent(new CustomEvent('term:' + name, { detail: detail || {} }));
    }

    function update(fresh) {
      paintRows(fresh);
      paintControls();
      paintSteps();
      emit('step', { i: i, n: n });
    }

    function follow() {
      if (screen && picked < 0) screen.scrollTop = screen.scrollHeight;
    }

    /* ---------- the player ---------- */
    var replayed = false, touched = false;
    function allowed() { return playing && inView && !hidden && !globalPaused(); }

    function schedule(ms) {
      clearTimeout(timer);
      timer = null;
      if (allowed()) timer = setTimeout(tick, ms);
    }

    function gapAfter(j) {
      var a = ts[j], b = ts[j + 1];
      if (!isFinite(a) || !isFinite(b)) return same;
      return Math.min(cap, Math.max(same, (b - a) * 1000));
    }

    function tick() {
      timer = null;
      if (!allowed()) return;
      if (i >= n) { finish(); return; }
      i++;
      update(true);
      caret(true);
      follow();
      if (i >= n) { schedule(same); return; }
      schedule(gapAfter(i - 1));
    }

    function finish() {
      playing = false;
      replayed = true;
      clearTimeout(timer);
      timer = null;
      caret(false);
      paintRows(false);
      paintControls();
      paintSteps();
      emit('done');
    }

    function play() {
      touched = true;
      if (!n) return;
      if (i >= n) { i = 0; paintRows(false); }
      pane.classList.add('is-armed');
      playing = true;
      replayed = true;
      paintControls();
      schedule(same);
    }

    function stop() {
      touched = true;
      playing = false;
      clearTimeout(timer);
      timer = null;
      caret(false);
      paintControls();
      paintSteps();
    }

    function seek(to) {
      touched = true;
      to = Math.max(0, Math.min(n, to | 0));
      clearTimeout(timer);
      timer = null;
      pane.classList.add('is-armed');
      i = to;
      caret(false);
      update(false);
      if (playing) { if (i >= n) finish(); else schedule(same); }
    }

    function highlight(from, to) {
      var on = from != null && isFinite(from);
      if (on && (to == null || !isFinite(to))) to = from;
      for (var j = 0; j < n; j++) {
        var hl = on && j >= from && j <= to;
        rows[j].classList.toggle('is-hl', hl);
      }
      if (live) live.textContent = on ? (from === to ? 'Line ' + (from + 1) + ' marked' : 'Lines ' + (from + 1) + ' to ' + (to + 1) + ' marked') : '';
    }

    function scrollToRow(j) {
      var r = rows[j];
      if (!r || !screen) return;
      var lbl = pane.querySelector('.term-label');
      var off = (lbl ? lbl.offsetHeight : 0) + 12;
      screen.scrollTop += r.getBoundingClientRect().top - screen.getBoundingClientRect().top - off;
    }

    /* the F home page's pick(): stop, show the whole session, light up the step's lines */
    function pick(k) {
      if (k == null || k < 0 || k >= steps.length) { clearPick(); return; }
      if (picked === k) { clearPick(); return; }
      picked = k;
      playing = false;
      seek(n);
      var s = steps[k];
      highlight(s.from, Math.min(s.to, n - 1));
      paintSteps();
      paintControls();
      scrollToRow(s.from);
    }

    function clearPick() {
      if (picked < 0) return;
      picked = -1;
      highlight(null);
      paintSteps();
      paintControls();
    }

    /* ---------- when to run ---------- */
    function resume() { if (allowed() && !timer) schedule(same); }

    if ('IntersectionObserver' in window) {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          var was = inView;
          inView = e.intersectionRatio >= 0.4 || (was && e.isIntersecting);
          if (!was && inView && !started) start();
          if (inView) resume(); else { clearTimeout(timer); timer = null; }
        });
      }, { threshold: [0, 0.4] });
      io.observe(pane);
    } else {
      inView = true;
    }
    document.addEventListener('visibilitychange', function () {
      hidden = document.hidden;
      if (hidden) { clearTimeout(timer); timer = null; } else resume();
    });
    if ('MutationObserver' in window) {
      new MutationObserver(function () {
        if (globalPaused()) { clearTimeout(timer); timer = null; } else resume();
      }).observe(root, { attributes: true, attributeFilter: ['class'] });
    }
    document.addEventListener('unv:pause', function () {
      if (globalPaused()) { clearTimeout(timer); timer = null; } else resume();
    });

    /* auto: hide the rows now (the screen keeps its height), play when the pane is seen */
    var started = false;
    function start() {
      started = true;
      if (mode !== 'auto' || reduced.matches || !n || touched) return;
      clearTimeout(timer);
      timer = null;
      i = openAt;
      paintRows(false);
      follow();
      playing = true;
      replayed = true;
      paintControls();
      paintSteps();
      if (allowed()) timer = setTimeout(tick, delay);
    }
    if (mode === 'auto' && !reduced.matches && n) {
      pane.classList.add('is-armed');
      i = openAt;
      paintRows(false);
      playing = true;
    }
    paintControls();
    paintSteps();
    if (!('IntersectionObserver' in window)) start();

    var api = {
      el: pane, n: n,
      index: function () { return i; },
      playing: function () { return playing; },
      play: function () { started = true; clearPick(); play(); },
      stop: stop,
      seek: function (to) { started = true; seek(to); },
      highlight: function (from, to) { highlight(from, to); },
      pick: pick,
      on: function (name, fn) { if (listeners[name] && typeof fn === 'function') listeners[name].push(fn); return api; }
    };
    if (registry) registry.set(pane, api);
    all.push(api);
    return api;
  }

  function initAll(scope) {
    var panes = (scope || document).querySelectorAll('.term[data-replay]');
    var out = [];
    for (var k = 0; k < panes.length; k++) {
      var m = panes[k].getAttribute('data-replay');
      if (m === 'auto' || m === 'off') out.push(initTerm(panes[k]));
    }
    return out;
  }

  UNV.term = { initTerm: initTerm, initAll: initAll, get: get };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { initAll(document); });
  else initAll(document);
})();
