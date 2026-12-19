/* Uninvited Intel: live.js. Enhancements to the server-rendered /live page (uninvited/pages_live.py).
   Without this file the page is complete as of the moment it was drawn. With it:
     - the decoy shell console reads /api/screen (data-poll) again: every 10 seconds while a visitor
       is connected, every 30 seconds otherwise, soon after the stream shows a shell command or an IIS
       exploit,
       and never while the tab is hidden. New lines are typed out unless reduced motion is asked for;
     - the event stream takes every new event from the /ws WebSocket, newest first, keeping the newest
       data-max rows. The socket is closed when the tab has been hidden for a minute and opened again
       (with the rows read again from data-feed) when it comes back. If the socket cannot be opened, the
       rows are read from data-feed every 30 seconds instead;
     - the globe module is loaded when the globe comes near the screen. It draws no arcs.
   An address links to its visitor page only through a key the server minted (/ip/{16 base32}).
   Words go in through textContent only. No markup is parsed from a string, and nothing a visitor sent
   is ever made a link. */
(function () {
  'use strict';

  var reduced = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  var LEFT = { cron: 'added a cron entry', user: 'changed a user', key: 'added an SSH key',
    unit: 'changed a service', mode: 'changed a file mode' };
  var SHELL_PROTOS = { IIS: 1, TNET: 1, SSH: 1 };

  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function samePath(s) { return typeof s === 'string' && s.charAt(0) === '/' && s.charAt(1) !== '/' && s.charAt(1) !== '\\'; }
  function keyHref(k) { return typeof k === 'string' && /^[a-z2-7]{16}$/.test(k) ? '/ip/' + k : null; }
  function visitorHref(h) { return typeof h === 'string' && /^\/ip\/[a-z2-7]{16}$/.test(h) ? h : null; }
  function nfmt(n) { return Number(n).toLocaleString('en-US'); }
  function plural(n, one, many) { return nfmt(n) + ' ' + (n === 1 ? one : (many || one + 's')); }
  function str(v, max) { return v === null || v === undefined ? '' : String(v).slice(0, max || 400); }
  function hms(ts) {
    var d = new Date(Number(ts) * 1000);
    return isFinite(d.getTime()) ? d.toISOString().slice(11, 19) : '';
  }
  function stamp(ts) {
    var d = new Date(Number(ts) * 1000);
    return isFinite(d.getTime()) ? d.toISOString().replace('.000', '') : '';
  }
  function getJSON(url) {
    return fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; });
  }

  var conf = { protos: {}, generic: [], web: [], max: 60 };
  (function () {
    var node = document.getElementById('live-conf');
    if (!node) return;
    try {
      var c = JSON.parse(node.textContent || '{}');
      if (c && typeof c === 'object') {
        if (c.protos && typeof c.protos === 'object') conf.protos = c.protos;
        if (Array.isArray(c.generic)) conf.generic = c.generic;
        if (Array.isArray(c.web)) conf.web = c.web;
        if (typeof c.max === 'number' && c.max > 0 && c.max <= 200) conf.max = c.max;
      }
    } catch (e) { /* the defaults */ }
  })();

  /* ================================================================ the console */

  function whoNode(ip, iso, href) {
    var w = el(href ? 'a' : 'span', 'who');
    if (href) w.setAttribute('href', href);
    w.appendChild(el('span', 'mono', str(ip, 45)));
    if (iso) { w.appendChild(document.createTextNode(' ')); w.appendChild(el('span', 'cc', str(iso, 2))); }
    return w;
  }

  function promptOf(m, ln) {
    if (ln && ln.prompt) return str(ln.prompt, 60);
    if (m && m.prompt) return str(m.prompt, 60);
    return str((m && m.cwd) || 'c:', 60).toUpperCase() + '>';
  }

  function noteRow(text) {
    var row = el('span', 'tl tl-note');
    row.appendChild(el('span', 'tl-n', '[' + text + ']'));
    return row;
  }

  /* One line. Returns {row, finish}: finish() writes the rest after the command was typed. */
  function lineRow(ln, m) {
    var out = str(ln.out, 4000).replace(/\r/g, '');
    if (ln.stager) return { row: noteRow(out), cmd: null };
    if (ln.check) {
      return { row: noteRow(out.indexOf('login accepted') === 0 ? 'logged in: ' + out.slice(16) : 'check from the visitor: ' + out), cmd: null };
    }
    var row = el('span', 'tl tl-cmd' + (ln.honey ? ' is-planted' : ''));
    row.appendChild(el('span', 'tl-p', promptOf(m, ln) + ' '));
    var cmd = el('span', 'tl-c');
    row.appendChild(cmd);
    function finish() {
      cmd.textContent = str(ln.cmd, 2000);
      cmd.classList.remove('lv-caret');
      if (ln.reuse) row.appendChild(el('span', 'tl-chip lv-reuse', 'used a planted secret'));
      (Array.isArray(ln.persist) ? ln.persist : []).forEach(function (p) {
        if (!p || typeof p !== 'object') return;
        var kind = str(p.kind, 12);
        row.appendChild(el('span', 'tl-o tl-n lv-sub', '[' + (LEFT[kind] || kind) + ': ' + str(p.what, 200) + ']'));
      });
      (Array.isArray(ln.fetch) ? ln.fetch : []).forEach(function (f) {
        if (!f || typeof f !== 'object') return;
        row.appendChild(el('span', 'tl-o tl-n lv-sub', '[fetch: ' + str(f.tool, 12) + ' ' + str(f.url, 200) +
          (f.file ? ' to ' + str(f.file, 80) : '') + ']'));
      });
      if (out) row.appendChild(el('span', 'tl-o' + (ln.honey ? ' lv-honey' : ''), out));
    }
    return { row: row, cmd: cmd, text: str(ln.cmd, 2000), finish: finish };
  }

  function stateOf(d) {
    var s = d && d.session && typeof d.session === 'object' ? d.session : null;
    var st = s && s.stager && typeof s.stager === 'object' ? s.stager : null;
    var typed = Number(d && d.commands) > 0 || !!st;
    var lines = s && Array.isArray(s.lines) ? s.lines : [];
    var shown = typed && lines.length ? s : null;
    var live = !!(d && d.state === 'live' && shown);
    /* the whole session's count (screen.build); the shown lines are only its newest few */
    var total = shown ? s.commands : null;
    var n = !shown ? 0 : (typeof total === 'number' && isFinite(total) && total >= 0 ? Math.floor(total)
      : lines.filter(function (l) { return l && !l.stager && !l.check; }).length);
    var text = live ? (n ? 'Visitor connected' : st ? 'Loader attempts in progress' : 'Connected, no commands yet')
      : (shown ? 'Idle: last visit replayed' : 'Waiting for a visitor');
    return { s: shown, live: live, n: n, stager: !!st, text: text };
  }

  function bootConsole() {
    var pane = $('#lv-term');
    if (!pane) return null;
    var url = pane.getAttribute('data-poll');
    if (!samePath(url)) return null;
    var screen = $('#lv-screen'), lines = $('#lv-lines'), state = $('#lv-state'), host = $('#lv-host'),
      os = $('#lv-os'), foot = $('#lv-foot'), say = $('#lv-say'), label = $('#lv-label'), detail = $('#lv-detail');
    var seen = {}, session = null, queue = [], busy = false, wasLive = null, timer = null, dueAt = 0, inflight = false, lastAsk = 0;
    var first = true;

    function nearBottom() { return !screen || screen.scrollHeight - screen.scrollTop - screen.clientHeight < 80; }
    function toBottom() { if (screen) screen.scrollTop = screen.scrollHeight; }
    function sig(ln) { return str(ln.ts) + '|' + str(ln.cmd, 2000) + '|' + str(ln.out, 4000).length; }

    function drain(m) {
      if (busy) return;
      busy = true;
      (function next() {
        var ln = queue.shift();
        if (!ln) { busy = false; return; }
        var stick = nearBottom();
        var r = lineRow(ln, m);
        lines.appendChild(r.row);
        if (!r.cmd) { if (stick) toBottom(); next(); return; }
        if (reduced || document.hidden) { r.finish(); if (stick) toBottom(); next(); return; }
        r.cmd.classList.add('lv-caret');
        var i = 0;
        (function type() {
          r.cmd.textContent = r.text.slice(0, ++i);
          if (stick) toBottom();
          if (i < r.text.length && i < 400) setTimeout(type, 30);
          else setTimeout(function () { r.finish(); if (stick) toBottom(); next(); }, 300);
        })();
      })();
    }

    /* The paragraph above the console (pages_live.summary_html says the same): someone on now, or the
       last session replayed, who, how they got in and how much they typed. */
    var VIA = { TNET: 'logged in over Telnet with a guessed password', SSH: 'logged in over SSH with a guessed password' };
    var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    function dayTime(ts) {
      var n = Number(ts);
      if (!n) return '';
      var t = new Date(n * 1000), p = function (x) { return (x < 10 ? '0' : '') + x; };
      return t.getUTCDate() + ' ' + MON[t.getUTCMonth()] + ' at ' + p(t.getUTCHours()) + ':' + p(t.getUTCMinutes()) + ' UTC';
    }
    function writeSummary(d, st, m) {
      var sum = $('#lv-sum');
      if (!sum) return;
      while (sum.firstChild) sum.removeChild(sum.firstChild);
      var s = st.s;
      if (!s) { sum.textContent = 'Nobody has typed on a decoy shell yet. When someone does, it shows here as it happens.'; return; }
      var lead = st.live ? (st.stager ? 'Someone is attacking the decoy now: ' : 'Someone is on the decoy shell right now: ')
        : 'Nobody is on a decoy shell right now. This is the last session, replayed: ';
      sum.appendChild(document.createTextNode(lead));
      sum.appendChild(whoNode(s.ip, null, keyHref(s.vkey)));
      var place = str(s.country || s.iso, 40);
      var did = st.stager
        ? 'sent an exploit that tries to load a program, ' + plural(Number(s.requests) || 0, 'time')
        : (VIA[m.via] || (m.prompt ? 'got a prompt' : 'broke into the Windows web server decoy with an exploit')) +
          ' and typed ' + plural(st.n, 'command');
      var when = dayTime(s.first_ts);
      var text = (place ? ' (' + place + ')' : '') + ' ' + did + (when ? ', starting ' + when : '') + '.' +
        (st.live ? ' New commands appear below as they are typed.'
          : ' Most sessions are bots running a script, so the commands come fast and many fail.');
      sum.appendChild(document.createTextNode(text));
    }

    /* the counts cover only the newest events read (pages_live._since says the same) */
    function since(d) {
      var when = d.sessions_since ? dayTime(d.sessions_since) : '';
      return when ? ' since ' + when : ' in the newest events read';
    }
    function writeFoot(d, st) {
      while (foot.firstChild) foot.removeChild(foot.firstChild);
      var sessions = Number(d.sessions) || 0;
      if (!st.s) {
        foot.textContent = sessions ? plural(sessions, 'visit') + since(d) + ', none has typed a command.' : 'Waiting for a visitor.';
        return;
      }
      var s = st.s;
      foot.appendChild(document.createTextNode((st.live ? 'Now' : 'Last') + ': '));
      foot.appendChild(whoNode(s.ip, null, keyHref(s.vkey)));
      var place = str(s.country || s.iso, 40);
      var rest = (place ? ' (' + place + '), ' : ', ') + plural(st.n, 'command');
      if (st.stager) rest += ', ' + plural(Number(s.requests) || 0, 'exploit request');
      rest += '. ' + plural(sessions, 'session') + since(d);
      var honey = Number(d.honey) || 0;
      if (honey) rest += ', ' + plural(honey, 'decoy secret') + ' taken';
      rest += '.';
      foot.appendChild(document.createTextNode(rest));
    }

    function paint(d) {
      if (!d || typeof d !== 'object') return;
      var m = d.machine && typeof d.machine === 'object' ? d.machine : {};
      var st = stateOf(d);
      state.textContent = st.text;
      pane.classList.toggle('is-live', st.live);
      pane.setAttribute('data-os', m.prompt ? 'nix' : 'win');
      if (host) host.textContent = str(m.host || 'decoy', 60) + ' (decoy)';
      if (os) os.textContent = str(m.os, 80);
      if (label) label.textContent = st.live ? 'LIVE' : st.s ? 'LAST SESSION, REPLAYED' : 'WAITING';
      writeSummary(d, st, m);
      if (detail) detail.textContent = st.s && st.s.first_ts
        ? 'session from ' + hms(st.s.first_ts) + ' UTC, last line ' + hms(st.s.last_ts) + ' UTC' : '';
      if (wasLive !== st.live) {
        if (wasLive !== null && say) say.textContent = st.live ? 'A visitor connected to the decoy shell' : 'The decoy shell session ended';
        wasLive = st.live;
      }
      writeFoot(d, st);
      var id = st.s ? str(st.s.ip, 45) + '@' + str(st.s.first_ts) : '';
      var all = st.s ? st.s.lines.filter(function (l) { return l && typeof l === 'object'; }) : [];
      if (id !== session || first) {
        /* the first answer or a different session: drawn whole at once (the first matches what the
           server drew, so nothing moves); only lines that arrive after it are typed out */
        session = id; seen = {}; queue = [];
        while (lines.firstChild) lines.removeChild(lines.firstChild);
        if (!st.s) {
          var empty = el('span', 'tl tl-note');
          empty.appendChild(el('span', 'tl-n',
            'Nobody has typed a command on these machines yet. They are decoys. A visitor who exploits the IIS decoy, ' +
            'or logs in over Telnet or SSH with a guessed password, gets a prompt. The visitors are real; the answers ' +
            'are invented and nothing they type is run. When one types, it appears here.'));
          lines.appendChild(empty);
        } else {
          all.forEach(function (ln) { seen[sig(ln)] = 1; var r = lineRow(ln, m); lines.appendChild(r.row); if (r.finish) r.finish(); });
        }
        toBottom();
      } else {
        all.forEach(function (ln) {
          var k = sig(ln);
          if (seen[k]) return;
          seen[k] = 1;
          queue.push(ln);
        });
        drain(m);
        /* the server keeps the newest lines; the page keeps a few more and drops the oldest */
        while (lines.children.length > 80) lines.removeChild(lines.firstChild);
      }
      first = false;
      schedule(st.live ? 10000 : 30000);
    }

    function ask() {
      if (document.hidden || inflight) return;
      inflight = true;
      lastAsk = Date.now();
      getJSON(url).then(function (d) { inflight = false; paint(d); if (!d) schedule(30000); });
    }
    function schedule(ms) {
      clearTimeout(timer);
      timer = null; dueAt = 0;
      if (!document.hidden) { timer = setTimeout(ask, ms); dueAt = Date.now() + ms; }
    }
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) clearTimeout(timer);
      else ask();
    });
    toBottom();
    /* the page was drawn from the same build a moment ago, so the first read waits one period */
    schedule(pane.classList.contains('is-live') ? 10000 : 30000);
    return {
      /* a shell command or an IIS exploit arrived: read the console soon, at most once every 3 seconds.
         A read already due sooner is left alone, so a burst cannot keep pushing it back. */
      nudge: function () {
        var wait = Math.max(1500, 3000 - (Date.now() - lastAsk));
        if (timer !== null && dueAt && dueAt - Date.now() <= wait) return;
        schedule(wait);
      }
    };
  }

  /* ================================================================ the stream */

  function get(pairs, key) {
    for (var i = 0; i < pairs.length; i++) if (pairs[i][0] === key) return pairs[i][1];
    return null;
  }

  /* {what, sub, ink} for a WebSocket event, by the same rules as the feed rows (pages_home.classify). */
  function describe(k) {
    var pairs = (Array.isArray(k.lines) ? k.lines : []).filter(function (p) { return Array.isArray(p) && p.length >= 2; })
      .map(function (p) { return [str(p[0], 40), str(p[1], 400)]; });
    var proto = str(k.proto, 12);
    var web = conf.web.indexOf(proto) >= 0;
    var exploit = get(pairs, 'exploit');
    var ran = get(pairs, 'shell');
    var mp = ((get(pairs, 'method') || '') + ' ' + (get(pairs, 'path') || '')).trim();
    if (ran !== null && !exploit) return { what: ran || '(blank line)', ink: 'shell' };
    if (exploit && conf.generic.indexOf(exploit) >= 0 && web) return { what: mp || exploit };
    if (exploit && conf.generic.indexOf(exploit) < 0) {
      var drop = get(pairs, 'dropper'), sni = get(pairs, 'sni'), path = get(pairs, 'path');
      return { what: exploit, ink: 'exploit', sub: drop ? 'downloads ' + drop : sni ? 'asked for ' + sni : path || '' };
    }
    var user = k.user, pw = k.pass;
    if (pw && typeof pw === 'object') pw = pw.shown;
    if (user !== null && user !== undefined && user !== '' && !web) {
      return { what: str(user, 64) + (pw === null || pw === undefined ? '' : ' : ' + str(pw, 64)) };
    }
    if (web) return { what: mp || exploit || 'request' };
    var first = pairs.length ? pairs[0][1] : '';
    return { what: get(pairs, 'probe') || first || str(k.label, 80) || 'connected, sent nothing' };
  }

  function rowNode(r, fresh) {
    var li = el('li', 'lv-row' + (fresh ? ' is-new' : ''));
    if (r.ink === 'shell' || r.ink === 'exploit') li.setAttribute('data-ink', r.ink);
    var a = el('div', 'lv-a');
    var t = el('time', 'lv-t', r.t || hms(r.ts));
    var dt = stamp(r.ts);
    if (dt) t.setAttribute('datetime', dt);
    a.appendChild(t);
    var tag = el('span', 'ptag', r.proto_label || r.proto);
    tag.setAttribute('data-p', str(r.proto, 12));
    a.appendChild(tag);
    var who = el('span', 'lv-who');
    who.appendChild(whoNode(r.ip, r.iso, r.href));
    a.appendChild(who);
    if (r.count) a.appendChild(el('span', 'lv-n', r.count));
    li.appendChild(a);
    li.appendChild(el('div', 'lv-what', str(r.what, 140)));
    if (r.sub) li.appendChild(el('div', 'lv-sub2', str(r.sub, 120)));
    return li;
  }

  function bootStream(onShell) {
    var box = $('.live .lv-stream');
    var list = $('#lv-list');
    if (!box || !list) return;
    var wsPath = box.getAttribute('data-ws'), feed = box.getAttribute('data-feed');
    var max = Number(box.getAttribute('data-max')) || conf.max;
    var dot = $('#lv-dot'), conn = $('#lv-conn');
    var hrefs = {};                          /* address -> /ip/{key}, from rows the server linked */
    function learn(ip, href) { if (ip && visitorHref(href)) hrefs[ip] = href; }
    $$('a.who', list).forEach(function (a) { var m = $('.mono', a); if (m) learn(m.textContent, a.getAttribute('href')); });

    var pending = [], flushTimer = null;
    function flush() {
      flushTimer = null;
      if (!pending.length || document.hidden) return;
      var stick = list.parentNode ? list.parentNode.scrollTop < 40 : true;
      var frag = document.createDocumentFragment();
      pending.slice(-max).reverse().forEach(function (r) { frag.appendChild(rowNode(r, !reduced)); });
      pending = [];
      var empty = $('.lv-empty', list);
      if (empty) list.removeChild(empty);
      list.insertBefore(frag, list.firstChild);
      while (list.children.length > max) list.removeChild(list.lastChild);
      if (stick && list.parentNode) list.parentNode.scrollTop = 0;
    }
    function add(r) {
      pending.push(r);
      if (pending.length > max) pending.shift();
      if (!flushTimer && !document.hidden) flushTimer = setTimeout(flush, 400);
    }

    function fromKnock(k) {
      if (!k || typeof k !== 'object') return null;
      var ip = str(k.ip, 45);
      if (!ip) return null;
      var href = keyHref(k.vkey) || hrefs[ip] || null;
      if (href) learn(ip, href);
      var d = describe(k);
      var proto = str(k.proto, 12);
      return { ts: k.ts, proto: proto, proto_label: str(conf.protos[proto] || proto, 12), ip: ip,
        iso: str(k.iso, 2) === 'XX' ? '' : str(k.iso, 2), href: href, what: d.what, sub: d.sub || '', ink: d.ink || '' };
    }

    function fromFeed(r) {
      if (!r || typeof r !== 'object') return null;
      var n = Number(r.count) || 1, distinct = Number(r.distinct) || 1;
      var href = visitorHref(r.href);
      learn(str(r.ip24, 45), href);
      return { ts: r.ts, t: str(r.t, 8), proto: str(r.proto, 12), proto_label: str(r.proto_label || r.proto, 12),
        ip: str(r.ip24, 45), iso: str(r.iso, 2), href: href, what: r.what, sub: r.sub,
        ink: r.ink === 'shell' || r.ink === 'exploit' ? r.ink : '',
        count: r.fam === 'shell' && distinct > 1 ? plural(n, 'command') : n > 1 ? 'x' + nfmt(n) : '' };
    }

    /* the rows read again from the feed: after the socket was closed, or while it cannot be opened */
    function refill() {
      if (!samePath(feed)) return;
      getJSON(feed).then(function (d) {
        if (!d || !Array.isArray(d.rows)) return;
        var rows = d.rows.map(fromFeed).filter(Boolean).slice(0, max);
        while (list.firstChild) list.removeChild(list.firstChild);
        var frag = document.createDocumentFragment();
        rows.forEach(function (r) { frag.appendChild(rowNode(r, false)); });
        if (!rows.length) frag.appendChild(el('li', 'lv-empty', 'Nothing has been recorded yet.'));
        list.appendChild(frag);
        pending = [];
      });
    }

    function status(text, up) {
      if (conn) conn.textContent = text;
      if (dot) dot.classList.toggle('is-up', !!up);
    }

    var ws = null, attempt = 0, retry = null, opened = false, polling = null, hideTimer = null, closedForHide = false;
    function startPolling() {
      if (polling || !samePath(feed)) return;
      status('newest first, read every 30 seconds', false);
      refill();
      polling = setInterval(function () { if (!document.hidden) refill(); }, 30000);
    }
    function connect() {
      clearTimeout(retry); retry = null;
      if (!samePath(wsPath) || !('WebSocket' in window)) { startPolling(); return; }
      var proto = location.protocol === 'https:' ? 'wss' : 'ws';
      try { ws = new WebSocket(proto + '://' + location.host + wsPath); } catch (e) { startPolling(); return; }
      ws.onopen = function () {
        attempt = 0; opened = true;
        if (polling) { clearInterval(polling); polling = null; }
        status('live, newest first', true);
      };
      ws.onmessage = function (ev) {
        var msg;
        try { msg = JSON.parse(ev.data); } catch (e) { return; }
        if (!msg || msg.type !== 'knock') return;
        var r = fromKnock(msg.data);
        if (!r) return;
        add(r);
        /* only a command typed on a decoy shell or an IIS exploit changes the console; a login attempt does not */
        if (onShell && SHELL_PROTOS[r.proto] && (r.ink === 'shell' || (r.proto === 'IIS' && r.ink === 'exploit'))) onShell();
      };
      ws.onclose = function () {
        ws = null;
        if (dot) dot.classList.remove('is-up');
        if (closedForHide) return;
        attempt += 1;
        if (!opened && attempt >= 3) { startPolling(); return; }
        status('reconnecting', false);
        if (navigator.onLine === false) { status('offline', false); return; }
        /* from about 1 s to a 30 s cap, with jitter, so a restart does not bring every page back at once */
        var wait = Math.min(30000, 1000 * Math.pow(2, attempt)) * (0.5 + Math.random() * 0.5);
        retry = setTimeout(connect, wait);
      };
      ws.onerror = function () { try { ws.close(); } catch (e) { /* closing */ } };
    }
    window.addEventListener('online', function () { if (!ws && !polling && !closedForHide) connect(); });
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        clearTimeout(hideTimer);
        hideTimer = setTimeout(function () {
          if (ws) { closedForHide = true; try { ws.close(); } catch (e) { /* closing */ } }
        }, 60000);
        return;
      }
      clearTimeout(hideTimer);
      if (closedForHide) { closedForHide = false; refill(); connect(); }
      else if (pending.length) flush();
    });
    connect();
  }

  /* ================================================================ the globe */

  function bootGlobe() {
    var fig = $('.live [data-globe]');
    if (!fig) return;
    var src = fig.getAttribute('data-globe-src') || '';
    if (!/^\/static\/ds\/globe\.js(\?v=[0-9a-f]{1,16})?$/.test(src)) src = '/static/ds/globe.js';
    function go() { import(src).catch(function () { return null; }); }      /* the module boots every [data-globe] */
    if (!('IntersectionObserver' in window)) { go(); return; }
    var io = new IntersectionObserver(function (es) {
      if (es.some(function (e) { return e.isIntersecting; })) { io.disconnect(); go(); }
    }, { rootMargin: '300px 0px' });
    io.observe(fig);
  }

  function boot() {
    var con = bootConsole();
    bootStream(con ? con.nudge : null);
    bootGlobe();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
