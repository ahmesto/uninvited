/*
 * Uninvited replay player.
 *
 * Plays back one recorded session on a decoy: the commands a visitor ran and what the decoy answered.
 * One file, no dependency, no network request. Every piece of text is put on the page with
 * textContent, never as HTML, so nothing a visitor typed can become markup or script.
 *
 * Replay format (what casefile.py writes):
 *
 *   { "v": 1,
 *     "title": "203.0.113.9 at December 12, 2026 at 03:14 UTC",
 *     "timing": "per-connection",              // or "exact"
 *     "machine": { "host": "mail", "os": "Ubuntu 22.04.5 LTS", "user": "root", "prompt": "root@mail:~#" },
 *     "steps": [ { "t": 0, "cmd": "uname -a", "out": "Linux mail ...", "note": "", "prompt": "" } ] }
 *
 * `t` is seconds since the first step. With timing "per-connection" the decoys only recorded the second
 * a connection arrived, so steps in one connection share a `t`; the player spaces them out and says so.
 * Long silences are shortened to a few seconds and marked, so a replay of a half hour takes seconds.
 *
 *   var ctl = UninvitedReplay.mount(element, replay, { autoplay: true });
 *   ctl.play(); ctl.pause(); ctl.restart(); ctl.seek(seconds); ctl.setSpeed(2); ctl.destroy();
 *
 * validate() and schedule() touch no DOM and are what the tests run under Node.
 */
(function (root) {
  'use strict';

  var MAX_STEPS = 500, MAX_TEXT = 4000, MAX_CMD = 300;
  var MAX_GAP = 4;            // seconds a long silence is shortened to
  var SAME_SECOND_GAP = 0.6;  // seconds between steps the decoy logged in the same second
  var TYPE_RATE = 0.04, MIN_TYPE = 0.35, MAX_TYPE = 3, OUT_DELAY = 0.25;
  var STYLE_ID = 'uninvited-replay-style';

  function str(v, n) { return (typeof v === 'string' ? v : (v == null ? '' : String(v))).slice(0, n); }
  function num(v, d) { v = Number(v); return isFinite(v) && v >= 0 ? v : d; }

  /** The replay made safe to play: known fields only, bounded, in time order. null when there is nothing to play. */
  function validate(raw) {
    if (!raw || typeof raw !== 'object' || !Array.isArray(raw.steps)) return null;
    var m = raw.machine && typeof raw.machine === 'object' ? raw.machine : {};
    var machine = { host: str(m.host, 40), os: str(m.os, 60), user: str(m.user, 30), prompt: str(m.prompt, 80) };
    var steps = [], last = 0;
    for (var i = 0; i < raw.steps.length && steps.length < MAX_STEPS; i++) {
      var s = raw.steps[i];
      if (!s || typeof s !== 'object') continue;
      var t = num(s.t, last);
      steps.push({ t: t, cmd: str(s.cmd, MAX_CMD), out: str(s.out, MAX_TEXT), note: str(s.note, 200), prompt: str(s.prompt, 80), _i: steps.length });
      last = t;
    }
    if (!steps.length) return null;
    steps.sort(function (a, b) { return a.t - b.t || a._i - b._i; });
    steps.forEach(function (s) { delete s._i; });
    return { title: str(raw.title, 160), timing: raw.timing === 'per-connection' ? 'per-connection' : 'exact', machine: machine, steps: steps };
  }

  /** When each step starts typing, starts answering and finishes, in playback seconds. */
  function schedule(replay) {
    var events = [], clock = 0, prev = null;
    replay.steps.forEach(function (s, i) {
      var gap = 0, silence = 0;
      if (prev) {
        var real = s.t - prev.t;
        gap = real <= 0 ? SAME_SECOND_GAP : Math.min(real, MAX_GAP);
        silence = real > MAX_GAP ? real : 0;
      }
      clock += gap;
      var typeDur = Math.min(MAX_TYPE, Math.max(MIN_TYPE, s.cmd.length * TYPE_RATE));
      var outAt = clock + typeDur + OUT_DELAY;
      var lines = s.out ? s.out.split('\n').length : 0;
      var end = outAt + Math.min(1.2, lines * 0.03);
      events.push({ i: i, start: clock, typeDur: typeDur, outAt: outAt, end: end, silence: silence });
      clock = end;
      prev = s;
    });
    return { events: events, duration: clock + 0.5 };
  }

  /** "0 s", "42 s", "5 min", "2 h 10 min": a real gap, for the line that marks a shortened silence. */
  function fmt(seconds) {
    seconds = Math.max(0, Math.round(seconds));
    if (seconds < 90) return seconds + ' s';
    if (seconds < 5400) return Math.round(seconds / 60) + ' min';
    var h = Math.floor(seconds / 3600), m = Math.round((seconds - h * 3600) / 60);
    if (m === 60) { h += 1; m = 0; }
    return h + ' h' + (m ? ' ' + m + ' min' : '');
  }

  var CSS = '.rp{border:1px solid var(--rp-edge,#2a2a2e);border-radius:12px;overflow:hidden;background:var(--rp-bg,#0b0b0c);color:var(--rp-text,#e8e8e6)}' +
    '.rp-bar{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;padding:8px 12px;border-bottom:1px solid var(--rp-edge,#2a2a2e);background:var(--rp-bar,#131316);font:13px/1.4 Arial,Helvetica,sans-serif}' +
    '.rp-btn{font:inherit;color:inherit;background:transparent;border:1px solid var(--rp-edge,#2a2a2e);border-radius:999px;padding:4px 12px;cursor:pointer}' +
    '.rp-btn:hover{background:rgba(127,127,127,.18)}.rp-btn[aria-pressed="true"]{background:var(--rp-text,#e8e8e6);color:var(--rp-bg,#0b0b0c)}' +
    '.rp-btn:focus-visible,.rp-scrub:focus-visible,.rp-screen:focus-visible{outline:2px solid var(--rp-accent,#ef4444);outline-offset:2px}' +
    '.rp-scrub{flex:1 1 140px;min-width:100px;accent-color:var(--rp-accent,#ef4444)}.rp-status{margin-left:auto;color:var(--rp-dim,#9a9aa0);font-variant-numeric:tabular-nums}' +
    '.rp-screen{height:360px;overflow:auto;padding:12px 14px;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}' +
    '.rp-prompt{color:var(--rp-prompt,#4ade80)}.rp-cursor{display:inline-block;width:.55em;height:1.05em;vertical-align:text-bottom;background:var(--rp-text,#e8e8e6);animation:rp-blink 1s steps(1) infinite}' +
    '.rp-out{margin:2px 0 8px;color:var(--rp-out,#c4c4c8)}.rp-note{margin:0 0 8px;font:12px/1.4 Arial,Helvetica,sans-serif;color:var(--rp-accent,#ef4444)}' +
    '.rp-quiet{margin:6px 0 10px;font:12px/1.4 Arial,Helvetica,sans-serif;color:var(--rp-dim,#9a9aa0)}.rp p.rp-fine{margin:0;padding:8px 14px;max-width:none;font:12px/1.5 Arial,Helvetica,sans-serif;color:var(--rp-dim,#9a9aa0);border-top:1px solid var(--rp-edge,#2a2a2e)}' +
    '.rp [hidden]{display:none!important}' +
    '@keyframes rp-blink{50%{opacity:0}}@media (prefers-reduced-motion:reduce){.rp-cursor{animation:none}}';

  function ensureStyle(doc) {
    if (doc.getElementById(STYLE_ID)) return;
    var st = doc.createElement('style');
    st.id = STYLE_ID;
    st.textContent = CSS;
    doc.head.appendChild(st);
  }

  /** Put a replay in `el`. Returns a controller, or null when there is nothing to play. */
  function mount(el, raw, opts) {
    opts = opts || {};
    var doc = el.ownerDocument;
    var win = doc.defaultView;
    var replay = validate(raw);
    while (el.firstChild) el.removeChild(el.firstChild);
    if (!replay) {
      var none = doc.createElement('p');
      none.textContent = 'Nothing to replay.';
      el.appendChild(none);
      return null;
    }
    ensureStyle(doc);
    var plan = schedule(replay);
    var prompt = replay.machine.prompt || '$';

    function mk(tag, cls, text) {
      var n = doc.createElement(tag);
      if (cls) n.className = cls;
      if (text != null) n.textContent = text;
      return n;
    }

    var root = mk('div', 'rp');
    var bar = mk('div', 'rp-bar');
    var playBtn = mk('button', 'rp-btn', 'Play');
    var restartBtn = mk('button', 'rp-btn', 'Restart');
    var endBtn = mk('button', 'rp-btn', 'Show all');
    [playBtn, restartBtn, endBtn].forEach(function (b) { b.type = 'button'; });
    bar.appendChild(playBtn); bar.appendChild(restartBtn); bar.appendChild(endBtn);
    var speedBtns = [1, 2, 4].map(function (v) {
      var b = mk('button', 'rp-btn', v + 'x');
      b.type = 'button';
      b.setAttribute('aria-label', 'Speed ' + v + ' times');
      b.setAttribute('aria-pressed', v === 1 ? 'true' : 'false');
      bar.appendChild(b);
      return { v: v, b: b };
    });
    var scrub = mk('input', 'rp-scrub');
    scrub.type = 'range'; scrub.min = '0'; scrub.max = String(Math.round(plan.duration * 100)); scrub.value = '0';
    scrub.setAttribute('aria-label', 'Position in the replay');
    bar.appendChild(scrub);
    var status = mk('span', 'rp-status', '');
    status.setAttribute('aria-live', 'polite');
    bar.appendChild(status);
    var screen = mk('div', 'rp-screen');
    screen.tabIndex = 0;
    screen.setAttribute('role', 'log');
    screen.setAttribute('aria-live', 'off');
    screen.setAttribute('aria-label', 'Commands the visitor ran and the decoy\'s replies');
    var fine = mk('p', 'rp-fine', replay.timing === 'per-connection'
      ? 'Times are recorded to the second for each connection. Commands in one connection are spaced out here, typing is animated and long silences are shortened, so this shows the order and the answers, not the exact speed.'
      : 'Silences longer than ' + MAX_GAP + ' seconds are shortened.');
    root.appendChild(bar); root.appendChild(screen); root.appendChild(fine);
    el.appendChild(root);

    var rows = replay.steps.map(function (s, i) {
      var ev = plan.events[i];
      var wrap = mk('div', 'rp-step');
      wrap.hidden = true;
      var quiet = null;
      if (ev.silence) { quiet = mk('div', 'rp-quiet', '(' + fmt(ev.silence) + ' of silence, shortened)'); wrap.appendChild(quiet); }
      var line = mk('div', 'rp-cmd');
      line.appendChild(mk('span', 'rp-prompt', (s.prompt || prompt) + ' '));
      var typed = mk('span', 'rp-typed', '');
      var cursor = mk('span', 'rp-cursor', '');
      cursor.setAttribute('aria-hidden', 'true');
      line.appendChild(typed); line.appendChild(cursor);
      wrap.appendChild(line);
      var out = mk('div', 'rp-out', s.out);
      out.hidden = true;
      wrap.appendChild(out);
      var note = null;
      if (s.note) { note = mk('div', 'rp-note', s.note); note.hidden = true; wrap.appendChild(note); }
      screen.appendChild(wrap);
      return { wrap: wrap, typed: typed, cursor: cursor, out: out, note: note, shown: -1 };
    });

    var pos = 0, speed = 1, playing = false, raf = 0, stamp = 0, lastStep = -2;

    function render(p, follow) {
      p = Math.max(0, Math.min(plan.duration, p));
      pos = p;
      var current = -1;
      for (var i = 0; i < rows.length; i++) {
        var ev = plan.events[i], r = rows[i], s = replay.steps[i];
        var visible = p >= ev.start;
        if (r.wrap.hidden === visible) r.wrap.hidden = !visible;
        if (!visible) {
          r.shown = -1;
          r.typed.textContent = '';
          r.out.hidden = true;
          if (r.note) r.note.hidden = true;
          continue;
        }
        current = i;
        var chars = p >= ev.start + ev.typeDur ? s.cmd.length : Math.floor((p - ev.start) / ev.typeDur * s.cmd.length);
        if (chars !== r.shown) { r.typed.textContent = s.cmd.slice(0, chars); r.shown = chars; }
        var answered = p >= ev.outAt;
        if (r.out.hidden === answered) r.out.hidden = !answered;
        if (r.note && r.note.hidden === answered) r.note.hidden = !answered;
        var last = i === rows.length - 1 || p < plan.events[i + 1].start;
        var showCursor = last && !answered;
        if (r.cursor.hidden === showCursor) r.cursor.hidden = !showCursor;
      }
      scrub.value = String(Math.round(p * 100));
      if (current !== lastStep) {
        lastStep = current;
        status.textContent = current < 0 ? 'Step 0 of ' + rows.length : 'Step ' + (current + 1) + ' of ' + rows.length;
      }
      if (follow && p > 0) screen.scrollTop = screen.scrollHeight;
    }

    function setPlaying(v) {
      playing = v;
      playBtn.textContent = v ? 'Pause' : (pos >= plan.duration ? 'Replay' : 'Play');
    }
    function frame(now) {
      if (!playing) return;
      var dt = stamp ? (now - stamp) / 1000 : 0;
      stamp = now;
      render(pos + dt * speed, true);
      if (pos >= plan.duration) { setPlaying(false); return; }
      raf = win.requestAnimationFrame(frame);
    }
    function play() {
      if (playing) return;
      if (pos >= plan.duration) render(0);
      setPlaying(true);
      stamp = 0;
      raf = win.requestAnimationFrame(frame);
    }
    function pause() { setPlaying(false); win.cancelAnimationFrame(raf); }
    function seek(sec) { render(num(sec, 0), true); if (!playing) setPlaying(false); }
    function setSpeed(v) {
      speed = v;
      speedBtns.forEach(function (x) { x.b.setAttribute('aria-pressed', x.v === v ? 'true' : 'false'); });
    }

    playBtn.addEventListener('click', function () { playing ? pause() : play(); });
    restartBtn.addEventListener('click', function () { pause(); render(0); play(); });
    endBtn.addEventListener('click', function () { pause(); render(plan.duration); setPlaying(false); });
    speedBtns.forEach(function (x) { x.b.addEventListener('click', function () { setSpeed(x.v); }); });
    scrub.addEventListener('input', function () { pause(); render(Number(scrub.value) / 100, true); });

    var reduce = win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (opts.autoplay && !reduce) {
      render(0);
      play();
    } else {
      render(plan.duration);        // the finished screen, so a reader sees everything before pressing Play
      setPlaying(false);
    }

    return {
      play: play, pause: pause, seek: seek, setSpeed: setSpeed, duration: plan.duration,
      restart: function () { pause(); render(0); play(); },
      render: render,
      position: function () { return pos; },
      destroy: function () { pause(); while (el.firstChild) el.removeChild(el.firstChild); }
    };
  }

  var api = { validate: validate, schedule: schedule, mount: mount, fmt: fmt };
  root.UninvitedReplay = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
