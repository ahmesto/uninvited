/* Uninvited Intel: home.js. The six sections of the home page, live.
   Without this file the page is complete: every section, number and list is in the HTML as the server
   drew it, one scrolling page. With it:
     - on a desktop with a fine pointer and a window tall enough (DECK_Q) the sections become a deck:
       one a screen, the section index in the bar, wheel or trackpad (one gesture, one section), the
       arrow keys, Page Up and Down, Home, End and the index move between them, the URL hash follows,
       and focus moves to each section's heading. One canvas behind the text draws the globe on Now
       with the last minute streaming left to right behind it, and the map on Where; going from Now
       to Where the globe unrolls into the map. Reduced motion: short cross-fades, nothing travels;
     - everywhere else the sections stay one page, and the globe, the stream and the map are drawn in
       their own slots;
     - one WebSocket (/ws, data-ws on the total, the socket /live reads) carries every event the moment
       it is recorded: the running total (the server's own count, sent with the event), a mark in the
       stream, a row at the top of Incoming, the three 24 hour counters and a ring on the globe. The
       counters are put back on the server's figures each minute (data-poll answers them with the time
       of their build, and only events after it are added). Without a socket the total is read from
       /api/stats (data-stats) and Incoming and the stream from data-poll every 10 seconds;
     - the session section shows a visitor on a decoy shell while one is typing ("shell:now" from
       chrome.js), the bars get a readout on hover, "15 min ago" counts on.
   Words go in through textContent only. No markup is parsed from a string and no code from text. */
(function () {
  'use strict';

  var root = document.querySelector('.home[data-deck]');
  if (!root) return;

  var EVERY = 30000;                 /* the slow jobs: "15 min ago" */
  var POLL = 10000;                  /* the fallback reads, with no socket */
  var RESYNC = 60000;                /* the counters back on the server's figures */
  var STREAM = 60000;                /* the last minute, in ms */
  /* the deck needs room for the hero, the stream and the totals on one screen: below this the page is
     one scrolling page, which every size reads well */
  var DECK_Q = '(min-width: 1200px) and (min-height: 700px) and (hover: hover) and (pointer: fine)';
  var html = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var reduced = !!(mq && mq.matches);

  function $(sel, r) { return (r || document).querySelector(sel); }
  function $$(sel, r) { return Array.prototype.slice.call((r || document).querySelectorAll(sel)); }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function paused() { return html.classList.contains('is-paused'); }
  function samePath(s) { return typeof s === 'string' && s.charAt(0) === '/' && s.charAt(1) !== '/' && s.charAt(1) !== '\\'; }
  function visitorHref(h) { return typeof h === 'string' && /^\/ip\/[a-z2-7]{16}$/.test(h) ? h : null; }
  function nfmt(n) { return Number(n).toLocaleString('en-US'); }
  function hms(d) { return d.toISOString().slice(11, 19); }
  function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
  function ease(t) { return t < .5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }
  function json(id) {
    var n = document.getElementById(id);
    if (!n) return null;
    try { return JSON.parse(n.textContent || 'null'); } catch (e) { return null; }
  }
  function getJSON(url) {
    return fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; });
  }

  var data = json('home-data') || {};
  var conf = { protos: {}, generic: [], web: [], ics: [], device: [], db: [], login: [], max: 40 };
  (function () {
    var c = json('home-conf');
    if (!c) return;
    ['generic', 'web', 'ics', 'device', 'db', 'login'].forEach(function (k) { if (Array.isArray(c[k])) conf[k] = c[k]; });
    if (c.protos && typeof c.protos === 'object') conf.protos = c.protos;
    if (typeof c.max === 'number' && c.max > 0 && c.max <= 200) conf.max = c.max;
  })();

  /* One timer for the slow jobs, while the tab is visible. */
  var jobs = [];
  function every(fn) { jobs.push(fn); }
  function startTimers() {
    var timer = null;
    function tick() { jobs.forEach(function (fn) { try { fn(); } catch (e) { /* keep the others going */ } }); }
    function start() { if (!timer) timer = setInterval(tick, EVERY); }
    function stop() { if (timer) { clearInterval(timer); timer = null; } }
    document.addEventListener('visibilitychange', function () { if (document.hidden) stop(); else { tick(); start(); } });
    if (!document.hidden) start();
  }

  /* ================================================================ describing an event */
  function has(list, v) { return list.indexOf(v) >= 0; }
  function str(v, max) { return v === null || v === undefined ? '' : String(v).slice(0, max || 400); }
  function pairsOf(k) {
    return (Array.isArray(k.lines) ? k.lines : []).filter(function (p) { return Array.isArray(p) && p.length >= 2; })
      .map(function (p) { return [str(p[0], 40), str(p[1], 400)]; });
  }
  function get(pairs, key) {
    for (var i = 0; i < pairs.length; i++) if (pairs[i][0] === key) return pairs[i][1];
    return null;
  }
  var ODD = /[\x00-\x08\x0e-\x1f\ufffd]/;

  /* {fam, ink, what, sub} for a live event, by the rules the server uses for an Incoming row
     (pages_home.classify). The event was published by the server; this only picks the words. */
  function describe(k, pairs) {
    var proto = str(k.proto, 12);
    var exploit = get(pairs, 'exploit'), ran = get(pairs, 'shell');
    var user = k.user, pw = k.pass;
    if (pw && typeof pw === 'object') pw = pw.shown;
    var mp = ((get(pairs, 'method') || '') + ' ' + (get(pairs, 'path') || '')).trim();
    function out(fam, what, ink, sub) { return { fam: fam, what: str(what, 140) || 'request', ink: ink || '', sub: str(sub, 120) }; }
    if (ran !== null && !exploit) return out('shell', ran || '(blank line)', 'shell');
    if (exploit && has(conf.generic, exploit) && has(conf.web, proto)) return out('web', mp || exploit);
    if (exploit && !has(conf.generic, exploit)) {
      var drop = get(pairs, 'dropper'), sni = get(pairs, 'sni'), path = get(pairs, 'path');
      return out('exploit', exploit, 'exploit', drop ? 'downloads ' + drop : sni ? 'asked for ' + sni : path || '');
    }
    if (has(conf.ics, proto)) return out('industrial', get(pairs, 'function') || get(pairs, 'probe') || 'industrial request');
    if (has(conf.device, proto)) return out('device', mp || get(pairs, 'probe') || 'probe');
    if (proto === 'MCP') return out('ai', get(pairs, 'rpc') || get(pairs, 'tool') || get(pairs, 'path'));
    if (proto === 'LLM') return out('ai', get(pairs, 'prompt') || get(pairs, 'model') || get(pairs, 'path'));
    if (proto === 'PORTAL' || proto === 'CLOUD') return out('cloud', get(pairs, 'flags') || mp || get(pairs, 'path'));
    if (proto === 'VNC' || proto === 'MQTT') {
      return out('login', get(pairs, 'typed') || get(pairs, 'topic') || get(pairs, 'filter') || get(pairs, 'client') || proto + ' connection');
    }
    var named = user !== null && user !== undefined && user !== '';
    if (has(conf.db, proto) && !(named && pw !== null && pw !== undefined)) {
      return out('database', get(pairs, 'command') || get(pairs, 'commands') || get(pairs, 'query') || get(pairs, 'script') ||
        get(pairs, 'collection') || get(pairs, 'index') || get(pairs, 'path') || 'connection');
    }
    if (proto === 'RDP') return out('login', named ? 'mstshash=' + str(user, 64) : 'connection request');
    if (named && (has(conf.login, proto) || has(conf.db, proto))) {
      var fam = has(conf.db, proto) ? 'database' : 'login';
      if (ODD.test(String(user)) || ODD.test(String(pw || ''))) return out(fam, 'binary data, not a login');
      return out(fam, str(user, 64) + (pw === null || pw === undefined ? '' : ' : ' + str(pw, 64)));
    }
    if (has(conf.web, proto)) return out('web', mp || exploit || 'request');
    return out('scan', get(pairs, 'probe') || (pairs.length ? pairs[0][1] : '') || 'connected, sent nothing');
  }
  /* the lane of the stream and the chip of Incoming, as pages_home.lane_of and chip_of */
  function laneOf(fam) { return fam === 'login' || fam === 'database' ? 0 : fam === 'shell' ? 1 : 2; }
  function chipOf(fam) { var l = laneOf(fam); return l === 0 ? 'login' : l === 1 ? 'shell' : fam === 'exploit' ? 'exploit' : 'probe'; }

  /* ================================================================ the stream's marks */
  /* {t (ms), lane, hot}: one per event. The server's marks carry whole seconds, so events in one
     second are spread over it in a fixed order; a live event is placed at the moment it arrived. */
  var marks = [];
  var seedAsOf = 0;
  function seedMarks(list, asOf) {
    if (!Array.isArray(list)) return;
    var per = {};
    var out = [];
    list.forEach(function (m) {
      if (!Array.isArray(m) || typeof m[0] !== 'number') return;
      var s = m[0];
      per[s] = (per[s] || 0) + 1;
      out.push({ t: s * 1000 + ((per[s] * 397) % 1000), lane: clamp(Number(m[1]) || 0, 0, 2), hot: m[2] === 1 });
    });
    var keep = marks.filter(function (m) { return m.live && m.s > (asOf || 0); });
    marks = out.concat(keep).sort(function (a, b) { return a.t - b.t; });
    if (asOf) seedAsOf = Math.max(seedAsOf, asOf);
  }
  function pruneMarks(now) {
    var cut = now - (KEEP_S + 10) * 1000;
    var i = 0;
    while (i < marks.length && marks[i].t < cut) i++;
    if (i) marks.splice(0, i);
    if (marks.length > 6000) marks.splice(0, marks.length - 6000);
  }

  /* ================================================================ the land and the renderer */
  var D2R = Math.PI / 180, TAU = Math.PI * 2;
  var KIND_RGB = { conn: '237,237,238', shell: '245,165,36', exploit: '255,77,77' };
  var land = null;
  function wrap(l) { l = ((l + 180) % 360 + 360) % 360; return l - 180; }

  /* The flat map is a Robinson projection, centred a little east of Greenwich so no continent is cut
     at the edge. RX and RY are its table, one entry per 5 degrees of latitude. */
  var CM = 11, LAT_N = 80, LAT_S = -56;
  var RX = [1, .9986, .9954, .99, .9822, .973, .96, .9427, .9216, .8962, .8679, .835, .7986, .7597, .7186, .6732, .6213, .5722, .5322];
  var RY = [0, .062, .124, .186, .248, .31, .372, .434, .4958, .5571, .6176, .6769, .7346, .7903, .8435, .8936, .9394, .9761, 1];
  function rob(lat) {
    var a = Math.min(89.999, Math.abs(lat)) / 5, i = Math.floor(a), f = a - i;
    return [RX[i] + (RX[i + 1] - RX[i]) * f, (RY[i] + (RY[i + 1] - RY[i]) * f) * (lat < 0 ? -1 : 1)];
  }
  function robInv(yn) {
    var s = yn < 0 ? -1 : 1, v = Math.abs(yn);
    for (var i = 0; i < 18; i++) if (v <= RY[i + 1]) return s * 5 * (i + (v - RY[i]) / (RY[i + 1] - RY[i]));
    return s * 90;
  }
  /* a place on the map, in units of the map's radius from its centre on the equator */
  function robXY(lat, lng) { var q = rob(lat); return [.8487 * q[0] * wrap(lng - CM) * D2R, 1.3523 * q[1]]; }
  var ROB_W = 5.3326, ROB_N = 1.3523 * rob(LAT_N)[1], ROB_S = -1.3523 * rob(LAT_S)[1];

  /* The globe turns slowly eastwards and starts with the place that sent the most in the last 24 hours
     coming into view. It stands still while the page is paused and with reduced motion. */
  var GLON = 84, TILT = .3, SPIN = 1.5;
  (function () {
    var t = Array.isArray(data.top) && data.top[0];
    if (t && typeof t.lng === 'number' && isFinite(t.lng)) GLON = wrap(t.lng + 16);
  })();
  var spun = 0, spinT = 0;
  function spin(now) {
    if (spinT && !reduced && !paused()) spun += Math.min(250, now - spinT) / 1000 * SPIN;
    spinT = now;
    return (GLON - spun) * D2R;
  }

  /* each point's share of the last 24 hours, from the heat cells: a soft disc around each cell, then
     a log scale so one busy place does not leave the rest dark */
  var cells = [], heatTop = 0;
  function heatRaw(la, lo) {
    var h = 0, cl = Math.cos(la * D2R);
    for (var j = 0; j < cells.length; j++) {
      var dla = la - cells[j][0];
      if (dla > 7 || dla < -7) continue;
      var dlo = wrap(lo - cells[j][1]) * cl;
      if (dlo > 7 || dlo < -7) continue;
      h += cells[j][2] * Math.exp(-(dla * dla + dlo * dlo) / 10);
    }
    return h;
  }
  function heatAt(la, lo) {
    if (!heatTop) return 0;
    var h = heatRaw(la, lo);
    return h > 0 ? Math.min(1, Math.log(1 + h) / heatTop) : 0;
  }

  function buildLand(doc) {
    if (!doc || !Array.isArray(doc.rows)) return null;
    var lat0 = Number(doc.lat0) || 0, step = Number(doc.step) || 1;
    var la = [], lo = [], rows = {};
    doc.rows.forEach(function (row) {
      if (!Array.isArray(row) || row.length < 4 || !(row[1] > 0)) return;
      rows[Math.round((row[0] - lat0) / step)] = row;
      for (var k = 2; k + 1 < row.length; k += 2) {
        for (var i = row[k]; i < row[k] + row[k + 1]; i++) { la.push(row[0]); lo.push(-180 + i * row[1]); }
      }
    });
    var n = la.length;
    var L = { n: n, lat0: lat0, step: step, rows: rows, X: new Float32Array(n), Y: new Float32Array(n),
      Z: new Float32Array(n), mx: new Float32Array(n), my: new Float32Array(n), heat: new Float32Array(n) };
    cells = (Array.isArray(data.cells) ? data.cells : []).filter(function (c) { return Array.isArray(c) && c.length === 3 && c[2] > 0; });
    var raw = new Float32Array(n), top = 0, i;
    for (i = 0; i < n; i++) {
      var cp = Math.cos(la[i] * D2R);
      L.X[i] = cp * Math.sin(lo[i] * D2R); L.Y[i] = Math.sin(la[i] * D2R); L.Z[i] = cp * Math.cos(lo[i] * D2R);
      var q = robXY(la[i], lo[i]);
      L.mx[i] = q[0]; L.my[i] = q[1];
      raw[i] = cells.length ? heatRaw(la[i], lo[i]) : 0;
      if (raw[i] > top) top = raw[i];
    }
    heatTop = top ? Math.log(1 + top) : 0;
    for (i = 0; i < n; i++) L.heat[i] = raw[i] > 0 ? Math.log(1 + raw[i]) / heatTop : 0;
    return L;
  }
  function isLand(L, lat, lng) {
    var r = L.rows[Math.round((lat - L.lat0) / L.step)];
    if (!r) return false;
    var idx = Math.round((wrap(lng) + 180) / r[1]);
    for (var k = 2; k + 1 < r.length; k += 2) if (idx >= r[k] && idx < r[k] + r[k + 1]) return true;
    return false;
  }

  var FONT_SANS = 'Inter, "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif';
  var FONT_MONO = '"JetBrains Mono", ui-monospace, Consolas, monospace';
  (function () {
    try {
      var cs = getComputedStyle(html);
      var fs = cs.getPropertyValue('--font-sans'), fm = cs.getPropertyValue('--font-mono');
      if (fs && fs.trim()) FONT_SANS = fs.trim();
      if (fm && fm.trim()) FONT_MONO = fm.trim();
    } catch (e) { /* the defaults */ }
  })();
  function dprNow() { return Math.min(2, window.devicePixelRatio || 1); }

  /* ---------- the flat map ---------- */
  /* The land as a lattice of round dots, brighter where more of the last 24 hours came from, drawn
     once into a canvas of its own for the room it is given and copied in each frame. */
  var mapCache = {};
  function buildMap(who, room) {
    if (!room || !(room.w > 40) || !(room.h > 20)) return null;
    var dpr = dprNow();
    var key = [Math.round(room.x), Math.round(room.y), Math.round(room.w), Math.round(room.h), dpr, land ? land.n : 0].join('|');
    var M = mapCache[who];
    if (M && M.key === key) return M;
    var R = Math.min(room.w / ROB_W, room.h / (ROB_N + ROB_S));
    M = { key: key, R: R, w: ROB_W * R, h: (ROB_N + ROB_S) * R, img: null, pad: 4 };
    M.x = room.x + (room.w - M.w) / 2; M.y = room.y + (room.h - M.h) / 2;
    M.ox = M.x + M.w / 2; M.oy = M.y + ROB_N * R;
    if (land) {
      var s = M.w / clamp(Math.round(M.w / 5.5), 80, 260);
      var c = (mapCache[who] && mapCache[who].img) || document.createElement('canvas');
      c.width = Math.ceil((M.w + M.pad * 2) * dpr); c.height = Math.ceil((M.h + M.pad * 2) * dpr);
      var x = c.getContext('2d');
      x.setTransform(dpr, 0, 0, dpr, (M.pad - M.x) * dpr, (M.pad - M.y) * dpr);
      var j = 0, py, px, lat, lam, h, kx;
      for (py = M.y + s * .4; py < M.y + M.h; py += s * .866, j++) {
        lat = robInv((M.oy - py) / (1.3523 * R));
        kx = .8487 * R * rob(lat)[0] * D2R;
        for (px = M.x + (j % 2 ? s / 2 : 0) + s * .3; px < M.x + M.w; px += s) {
          lam = (px - M.ox) / kx;
          if (lam > 180 || lam < -180 || !isLand(land, lat, lam + CM)) continue;
          h = heatAt(lat, wrap(lam + CM));
          x.globalAlpha = .25 + .67 * Math.pow(h, .75);
          x.fillStyle = h > .02 ? '#ececf0' : '#b4b4be';
          x.beginPath(); x.arc(px, py, s * (.27 + .09 * h), 0, TAU); x.fill();
        }
      }
      M.img = c;
    }
    mapCache[who] = M;
    return M;
  }
  function mapXY(M, lat, lng) {
    var q = robXY(clamp(lat, LAT_S, LAT_N), lng);
    return [M.ox + M.R * q[0], M.oy - M.R * q[1]];
  }

  /* ---------- what arrives: a ring where an event lands, then a dot that fades ---------- */
  var HIT_S = 9, TAG_S = 4.5;
  var hits = [], tags = [], lastTag = 0;
  function addHit(e) {
    if (!e || typeof e.lat !== 'number' || typeof e.lng !== 'number' || !isFinite(e.lat) || !isFinite(e.lng)) return;
    var now = performance.now();
    var hgt = { lat: e.lat, lng: e.lng, kind: KIND_RGB[e.kind] ? e.kind : 'conn', t: now };
    hits.push(hgt);
    if (hits.length > 260) hits.shift();
    /* on the map the notable ones carry a label for a few seconds: every exploit and typed command
       there is room for, and otherwise one event now and then, so the map is never unlabelled */
    var text = typeof e.tag === 'string' ? e.tag : '';
    if (!text || tags.length >= 3) return;
    if (hgt.kind === 'conn' && (tags.length || now - lastTag < 2600)) return;
    var q = robXY(clamp(e.lat, LAT_S, LAT_N), e.lng);
    for (var i = 0; i < tags.length; i++) {
      var o = robXY(clamp(tags[i].lat, LAT_S, LAT_N), tags[i].lng);
      if (Math.abs(o[1] - q[1]) < .16 && Math.abs(o[0] - q[0]) < 1.5) return;
    }
    tags.push({ lat: e.lat, lng: e.lng, kind: hgt.kind, t: now, text: text.slice(0, 46) });
    lastTag = now;
  }
  function pruneHits(now) {
    while (hits.length && now - hits[0].t > HIT_S * 1000) hits.shift();
    while (tags.length && now - tags[0].t > TAG_S * 1000) tags.shift();
  }
  /* sq is how square-on the surface faces the viewer (1 on the map), so a ring near the globe's edge
     is drawn as the flattened ellipse it would be */
  function hitMark(ctx, x, y, age, rgb, al, sq) {
    if (age < 1.5 && !reduced) {
      var f = age / 1.5, e2 = 1 - (1 - f) * (1 - f), rr = 3 + 15 * e2;
      ctx.strokeStyle = 'rgba(' + rgb + ',' + ((1 - f) * .85 * al).toFixed(3) + ')';
      ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.ellipse(x, y, rr, rr * (.45 + .55 * sq), 0, 0, TAU); ctx.stroke();
    }
    var ca = age < .3 ? 1 : Math.max(0, 1 - (age - .3) / (HIT_S - .5));
    ctx.fillStyle = 'rgba(' + rgb + ',' + (ca * al).toFixed(3) + ')';
    ctx.beginPath(); ctx.arc(x, y, age < .3 ? 3 : 2.1, 0, TAU); ctx.fill();
  }
  /* a numbered pin for one of the busiest places; the list beside it carries the same number */
  function badge(ctx, x, y, n, al) {
    var keep = ctx.globalAlpha;
    ctx.globalAlpha = keep * al;
    ctx.fillStyle = '#0b0b0d';
    ctx.beginPath(); ctx.arc(x, y, 8, 0, TAU); ctx.fill();
    ctx.strokeStyle = 'rgba(255,255,255,.5)'; ctx.lineWidth = 1; ctx.stroke();
    ctx.fillStyle = '#f2f2f0'; ctx.fillText(String(n), x, y + .5);
    ctx.fillStyle = 'rgba(255,255,255,.5)'; ctx.fillRect(Math.round(x), y + 8, 1, 5);
    ctx.globalAlpha = keep;
  }
  function picks(n) {
    var top = Array.isArray(data.top) ? data.top : [];
    return top.slice(0, n).filter(function (p) {
      return p && typeof p.lat === 'number' && typeof p.lng === 'number' && isFinite(p.lat) && isFinite(p.lng);
    });
  }

  /* ---------- the globe ---------- */
  /* G is {cx, cy, r, halo, pins}. The body is opaque, so whatever was drawn before it (the stream)
     passes behind it. The glow outside the limb is a gradient that reaches nothing at its own edge,
     drawn on the canvas the globe is on, so it has no box to be cut by. */
  var BK = [[], [], [], [], [], []], BA = [.10, .18, .30, .46, .66, .92];
  var gca = 1, gsa = 0, gct = Math.cos(TILT), gst = Math.sin(TILT), px = 0, py = 0, pz = 0;
  function setSpin(rot) { gca = Math.cos(rot); gsa = Math.sin(rot); }
  function P(lat, lng) {
    var cp = Math.cos(lat * D2R), X = cp * Math.sin(lng * D2R), Y = Math.sin(lat * D2R), Z = cp * Math.cos(lng * D2R);
    var z0 = Z * gca + X * gsa;
    px = X * gca - Z * gsa; py = Y * gct - z0 * gst; pz = Y * gst + z0 * gct;
  }
  function drawHalo(ctx, G) {
    var k = G.halo || 1.55, cx = G.cx, cy = G.cy, r = G.r;
    var hg = ctx.createRadialGradient(cx, cy, r * .96, cx, cy, r * k);
    hg.addColorStop(0, 'rgba(206,214,236,.115)'); hg.addColorStop(.12, 'rgba(206,214,236,.07)');
    hg.addColorStop(.35, 'rgba(206,214,236,.03)'); hg.addColorStop(.7, 'rgba(206,214,236,.008)');
    hg.addColorStop(1, 'rgba(206,214,236,0)');
    ctx.fillStyle = hg;
    ctx.beginPath(); ctx.arc(cx, cy, r * k + 1, 0, TAU); ctx.fill();
  }
  function drawBody(ctx, G) {
    var cx = G.cx, cy = G.cy, r = G.r, la, lo, pen;
    var bg = ctx.createRadialGradient(cx - r * .42, cy - r * .5, r * .05, cx, cy, r);
    bg.addColorStop(0, '#16161b'); bg.addColorStop(.55, '#0d0d10'); bg.addColorStop(1, '#08080a');
    ctx.fillStyle = bg;
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, TAU); ctx.fill();
    ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(255,255,255,.045)';
    ctx.beginPath();
    for (lo = -180; lo < 180; lo += 30) {
      pen = false;
      for (la = -84; la <= 84; la += 4) {
        P(la, lo);
        if (pz > 0) { if (pen) ctx.lineTo(cx + r * px, cy - r * py); else ctx.moveTo(cx + r * px, cy - r * py); pen = true; } else pen = false;
      }
    }
    for (la = -60; la <= 60; la += 30) {
      pen = false;
      for (lo = -180; lo <= 180; lo += 4) {
        P(la, lo);
        if (pz > 0) { if (pen) ctx.lineTo(cx + r * px, cy - r * py); else ctx.moveTo(cx + r * px, cy - r * py); pen = true; } else pen = false;
      }
    }
    ctx.stroke();
  }
  var LX = -.46, LY = .58, LZ = .67;      /* the light, from the upper left in front */
  function drawGlobeDots(ctx, G) {
    if (!land) return;
    var L = land, cx = G.cx, cy = G.cy, r = G.r, i, b, X, Y, Z, x, y, z, z0, q;
    for (i = 0; i < 6; i++) BK[i].length = 0;
    for (i = 0; i < L.n; i++) {
      X = L.X[i]; Y = L.Y[i]; Z = L.Z[i];
      z0 = Z * gca + X * gsa; z = Y * gst + z0 * gct;
      if (z < .03) continue;
      x = X * gca - Z * gsa; y = Y * gct - z0 * gst;
      b = (.16 + .78 * Math.max(0, x * LX + y * LY + z * LZ)) * Math.min(1, z * 3.4) * (.62 + 1.1 * L.heat[i]);
      b = b >= 1 ? 5 : (b * 5.99) | 0;
      BK[b].push(cx + r * x, cy - r * y);
    }
    var dr = Math.max(.62, r * D2R * L.step * .27);
    for (b = 0; b < 6; b++) {
      q = BK[b];
      if (!q.length) continue;
      ctx.fillStyle = 'rgba(226,226,232,' + BA[b] + ')';
      if (dr < 1.25) { for (i = 0; i < q.length; i += 2) ctx.fillRect(q[i] - dr, q[i + 1] - dr, dr * 2, dr * 2); }
      else {
        ctx.beginPath();
        for (i = 0; i < q.length; i += 2) { ctx.moveTo(q[i] + dr, q[i + 1]); ctx.arc(q[i], q[i + 1], dr, 0, TAU); }
        ctx.fill();
      }
    }
  }
  function drawRim(ctx, G) {
    var cx = G.cx, cy = G.cy, r = G.r;
    ctx.lineWidth = 1; ctx.strokeStyle = 'rgba(255,255,255,.10)';
    ctx.beginPath(); ctx.arc(cx, cy, r - .5, 0, TAU); ctx.stroke();
    var lg = ctx.createLinearGradient(cx - r, cy - r, cx + r * .2, cy + r * .2);
    lg.addColorStop(0, 'rgba(255,255,255,.55)'); lg.addColorStop(.5, 'rgba(255,255,255,.12)'); lg.addColorStop(1, 'rgba(255,255,255,0)');
    ctx.strokeStyle = lg; ctx.lineWidth = 1.25;
    ctx.beginPath(); ctx.arc(cx, cy, r - .5, Math.PI * .78, Math.PI * 1.72); ctx.stroke();
  }
  function drawGlobe(ctx, G, now, a) {
    if (!G || a <= 0) return;
    var cx = G.cx, cy = G.cy, r = G.r, i;
    setSpin(spin(now));
    ctx.globalAlpha = a;
    drawHalo(ctx, G);
    drawBody(ctx, G);
    drawGlobeDots(ctx, G);
    drawRim(ctx, G);
    for (i = hits.length - 1; i >= 0; i--) {
      var e = hits[i], age = (now - e.t) / 1000;
      if (age > HIT_S) break;
      if (age < 0) continue;
      P(e.lat, e.lng);
      if (pz < .08) continue;
      hitMark(ctx, cx + r * px, cy - r * py, age, KIND_RGB[e.kind], Math.min(1, pz * 2.2), pz);
    }
    var pk = picks(G.pins || 0);
    if (pk.length) {
      ctx.font = '600 10px ' + FONT_MONO; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      pk.forEach(function (p, n) {
        P(p.lat, p.lng);
        if (pz >= .3) badge(ctx, cx + r * px, cy - r * py - 15, n + 1, Math.min(1, (pz - .3) * 4));
      });
    }
    ctx.globalAlpha = 1;
  }

  /* ---------- the map, as drawn each frame ---------- */
  function drawMap(ctx, M, now, a) {
    if (!M || a <= 0) return;
    var i, p, e, age;
    ctx.globalAlpha = a;
    if (M.img) ctx.drawImage(M.img, M.x - M.pad, M.y - M.pad, M.w + M.pad * 2, M.h + M.pad * 2);
    for (i = hits.length - 1; i >= 0; i--) {
      e = hits[i]; age = (now - e.t) / 1000;
      if (age > HIT_S) break;
      if (age < 0) continue;
      p = mapXY(M, e.lat, e.lng);
      hitMark(ctx, p[0], p[1], age, KIND_RGB[e.kind], 1, 1);
    }
    var pk = picks(M.w >= 560 ? 5 : 3);
    ctx.font = '600 10px ' + FONT_MONO; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    pk.forEach(function (pl, n) { p = mapXY(M, pl.lat, pl.lng); badge(ctx, p[0], p[1] - 15, n + 1, 1); });
    if (M.w >= 560) {
      ctx.font = '500 11px ' + FONT_MONO; ctx.textBaseline = 'middle'; ctx.textAlign = 'left';
      for (i = 0; i < tags.length; i++) {
        var g = tags[i];
        age = (now - g.t) / 1000;
        if (age > TAG_S || age < 0) continue;
        p = mapXY(M, g.lat, g.lng);
        var tw = ctx.measureText(g.text).width + 18, al = clamp(Math.min(age / .18, (TAG_S - age) / .4), 0, 1);
        var left = p[0] + tw + 24 > M.x + M.w;
        var bx = Math.round(left ? p[0] - 14 - tw : p[0] + 14), by = Math.round(p[1] - 28), rgb = KIND_RGB[g.kind];
        ctx.globalAlpha = a * al;
        ctx.strokeStyle = 'rgba(' + rgb + ',.7)'; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(p[0] + (left ? -4 : 4), p[1] - 4); ctx.lineTo(p[0] + (left ? -14 : 14), by + 10); ctx.stroke();
        ctx.fillStyle = 'rgba(9,9,11,.94)'; ctx.fillRect(bx, by - 10, tw, 20);
        ctx.strokeStyle = 'rgba(255,255,255,.16)'; ctx.strokeRect(bx + .5, by - 9.5, tw - 1, 19);
        ctx.fillStyle = 'rgba(' + rgb + ',1)'; ctx.fillRect(bx, by - 10, 2, 20);
        ctx.fillStyle = '#e8e8ea'; ctx.fillText(g.text, bx + 10, by + .5);
      }
    }
    ctx.globalAlpha = 1;
  }

  /* ---------- between the two: the globe opens out into the map ---------- */
  /* mm runs 0 (the globe) to 1 (the map). The body and its glow go first, each dot travels from where
     it is on the globe to where it is on the map (the side facing away appears in place), and the
     map's own lattice takes over at the end. */
  function drawMorph(ctx, G, M, mm, now) {
    setSpin(spin(now));
    var ga = 1 - clamp(mm / .4, 0, 1);
    if (ga > 0) { ctx.globalAlpha = ga; drawHalo(ctx, G); drawBody(ctx, G); if (mm <= 0) drawRim(ctx, G); ctx.globalAlpha = 1; }
    var out = 1 - clamp((mm - .7) / .3, 0, 1);
    if (land && out > 0) {
      var L = land, cx = G.cx, cy = G.cy, r = G.r, i, X, Y, Z, x, y, z, z0, mxp, myp, e, ag, am, al, s;
      ctx.fillStyle = '#e2e2e8';
      for (i = 0; i < L.n; i++) {
        X = L.X[i]; Y = L.Y[i]; Z = L.Z[i];
        z0 = Z * gca + X * gsa; z = Y * gst + z0 * gct;
        mxp = M.ox + M.R * L.mx[i]; myp = M.oy - M.R * L.my[i];
        am = .22 + .5 * L.heat[i];
        if (z > .03) {
          x = X * gca - Z * gsa; y = Y * gct - z0 * gst;
          ag = Math.min(1, (.16 + .78 * Math.max(0, x * LX + y * LY + z * LZ)) * Math.min(1, z * 3.4) * (.62 + 1.1 * L.heat[i]));
          e = ease(clamp((mm - .2 * (1 - z)) / .8, 0, 1));
          x = cx + r * x; y = cy - r * y;
          x += (mxp - x) * e; y += (myp - y) * e;
          al = ag + (am - ag) * e;
        } else {
          e = clamp((mm - .3) / .4, 0, 1);
          x = mxp; y = myp; al = am * e;
        }
        if (al <= .01) continue;
        s = 1.5 + .7 * e;
        ctx.globalAlpha = al * out;
        ctx.fillRect(x - s / 2, y - s / 2, s, s);
      }
      ctx.globalAlpha = 1;
    }
    drawMap(ctx, M, now, clamp((mm - .55) / .45, 0, 1));
  }

  /* ---------- the last minute ---------- */
  /* One mark per event, newest at the NOW line on the left, moving right. T is {x0, y, h, x60, xEnd,
     dimX}: the minute runs from x0 to x60 and the marks carry on past it, fainter, to xEnd. In the
     deck the globe is drawn after this, over the middle of that run, so the marks pass behind it. */
  var LANE_RGB = ['237,237,238', '245,165,36', '150,150,158'];
  var KEEP_S = 240;
  function drawStream(ctx, T, now, a) {
    if (!T || a <= 0) return;
    var lh = T.h / 3, pps = (T.x60 - T.x0) / (STREAM / 1000), run = T.xEnd - T.x0;
    var fade = T.dimX === null ? Math.min(60, run * .1) : 140;
    var i, x, m, age, al, fl, probe, w, h;
    ctx.globalAlpha = a;
    for (i = 0; i < 3; i++) {
      var ty = Math.round(T.y + lh * (i + .5));
      var gr = ctx.createLinearGradient(T.x0, 0, T.xEnd, 0);
      gr.addColorStop(0, 'rgba(255,255,255,.11)');
      gr.addColorStop(clamp((T.x60 - T.x0) / run, .02, .98), 'rgba(255,255,255,.07)');
      gr.addColorStop(1, 'rgba(255,255,255,' + (T.dimX === null ? '.07' : '0') + ')');
      ctx.fillStyle = gr; ctx.fillRect(T.x0, ty, run, 1);
    }
    ctx.fillStyle = 'rgba(255,255,255,.2)';
    for (i = 1; i <= 6; i++) { x = Math.round(T.x0 + i * 10 * pps); ctx.fillRect(Math.min(x, T.xEnd - 1), T.y + T.h + 4, 1, i % 3 ? 4 : 8); }
    /* a busy minute is drawn with hairline login marks, so it reads as texture and not as a barcode;
       a quiet one keeps the full 2 px mark */
    var busy = 0;
    for (i = marks.length - 1; i >= 0 && now - marks[i].t < STREAM; i--) busy++;
    var thin = busy / (T.x60 - T.x0) > .16;
    for (i = marks.length - 1; i >= 0; i--) {
      m = marks[i];
      age = (now - m.t) / 1000;
      if (age < 0) age = 0;
      x = T.x0 + age * pps;
      if (x > T.xEnd) break;
      al = age < 60 ? .95 - .3 * (age / 60) : .42;
      al *= clamp((T.xEnd - x) / fade, 0, 1) * clamp((KEEP_S - age) / 30, 0, 1);
      if (T.dimX !== null && x > T.dimX) al *= .55;
      if (al <= 0) continue;
      fl = m.live && age < .45 && !reduced ? 1 - age / .45 : 0;
      probe = m.lane === 2 && !m.hot;
      w = (m.lane || !thin ? 2 : 1) + fl * 2; h = lh * (probe ? .34 : m.lane ? .62 : .54) * (1 + fl * .35);
      ctx.fillStyle = 'rgba(' + (m.lane === 2 && m.hot ? '255,77,77' : LANE_RGB[m.lane]) + ',' + al.toFixed(3) + ')';
      ctx.fillRect(fl ? x - w / 2 : Math.round(x), T.y + lh * (m.lane + .5) - h / 2, w, h);
    }
    ctx.globalAlpha = 1;
  }

  function sizeCanvas(cv, w, h) {
    var dpr = Math.min(2, window.devicePixelRatio || 1);
    var W = Math.max(1, Math.round(w * dpr)), H = Math.max(1, Math.round(h * dpr));
    if (cv.width !== W || cv.height !== H) { cv.width = W; cv.height = H; }
    var ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return ctx;
  }

  /* the stream stands still while paused */
  var frozenAt = 0;
  function streamNow() {
    if (paused()) { if (!frozenAt) frozenAt = Date.now(); return frozenAt; }
    frozenAt = 0;
    return Date.now();
  }

  /* ================================================================ the deck */
  var sections = $$('.hs', root);
  var vp = $('.hd-vp', root);
  var cv = $('.hd-cv', root);
  var idx = $$('.hb-i', root);
  var line = $('.hb-line', root);
  var tot = $('#hb-tot');
  var deckQ = window.matchMedia ? window.matchMedia(DECK_Q) : null;
  var deck = false, cur = 0, move = null, pending = null, raf = 0, geo = null, slots = null;
  var moveTimer = 0, moveAnims = [];

  function offsetIn(node, stop) {
    var x = 0, y = 0, e = node;
    while (e && e !== stop) { x += e.offsetLeft || 0; y += e.offsetTop || 0; e = e.offsetParent; }
    return { x: x, y: y, w: node.offsetWidth, h: node.offsetHeight };
  }
  /* The geometry of the canvas, measured without the transforms of a move. The globe sits in the gap
     between the two columns of the first screen, centred on the lanes of the last minute, so the
     minute runs into it from the left and carries on behind it. Its radius comes from the window and
     is handed to the stylesheet (--gr), which keeps the columns clear of it. */
  function measure() {
    var t = $('.ln-track', root), mp = $('.map', root), inn = $('.hs-now .hs-in', root);
    var hero = $('.now-hero', root), tot = $('.now-tot', root);
    var out = { vw: vp.clientWidth, vh: vp.clientHeight };
    var r = Math.round(clamp(Math.min(out.vh * .3, (out.vw - 470) / 5), 96, 400));
    root.style.setProperty('--gr', r + 'px');
    if (inn && t) {
      var box = offsetIn(inn, vp), q = offsetIn(t, vp);
      var cx = box.x + box.w / 2;
      if (hero && tot) { var a = offsetIn(hero, vp), b = offsetIn(tot, vp); if (b.x > a.x + a.w) cx = (a.x + a.w + b.x) / 2; }
      out.G = { cx: cx, cy: q.y + q.h / 2, r: r, halo: 1.55, pins: 3 };
      var x60 = clamp(cx - r - 30, q.x + 120, q.x + q.w);
      out.T = { x0: q.x + 1, y: q.y, h: q.h, x60: x60, xEnd: q.x + q.w, dimX: cx };
      ticks(t, x60 - q.x);
    }
    if (mp) out.room = offsetIn(mp, vp);
    geo = out;
  }
  /* the time labels under the lanes; the last one ends where the minute ends */
  function ticks(track, span) {
    $$('.ln-tick', track).forEach(function (s) {
      var f = Number(s.getAttribute('data-age')) * 1000 / STREAM;
      s.style.left = Math.round(span * f) + 'px';
      s.classList.toggle('is-end', f >= 1);
    });
  }
  function deckMap() { return geo && geo.room ? buildMap('deck', geo.room) : null; }

  var lastPaint = 0;
  function drawDeck() {
    raf = 0;
    if (!deck || !geo || document.hidden) return;
    var now = performance.now();
    /* the stream moves about 8 px a second and the globe a degree and a half: 30 frames a second is
       smooth and half the work */
    if (!move && now - lastPaint < 30) { raf = requestAnimationFrame(drawDeck); return; }
    lastPaint = now;
    var W = vp.clientWidth, H = vp.clientHeight;
    if (W !== geo.vw || H !== geo.vh) measure();
    var ctx = sizeCanvas(cv, W, H);
    ctx.clearRect(0, 0, W, H);
    var wall = streamNow();
    pruneHits(now);
    if (move) {
      var p = clamp((now - move.t0) / move.dur, 0, 1);
      if (move.morph && geo.G && deckMap()) {
        var mm = ease(move.from === 0 ? p : 1 - p);
        drawStream(ctx, geo.T, wall, 1 - clamp(mm * 2.5, 0, 1));
        drawMorph(ctx, geo.G, deckMap(), mm, now);
      } else {
        drawPose(ctx, move.from, 1 - clamp(p / .6, 0, 1), now, wall);
        drawPose(ctx, move.to, clamp((p - .25) / .75, 0, 1), now, wall);
      }
      if (p < 1) raf = requestAnimationFrame(drawDeck);
      return;
    }
    drawPose(ctx, cur, 1, now, wall);
    schedule();
  }
  function drawPose(ctx, i, a, now, wall) {
    if (a <= 0) return;
    if (i === 0) {
      drawStream(ctx, geo.T, wall, a);
      drawGlobe(ctx, geo.G, now, a);
    } else if (i === 1) {
      drawMap(ctx, deckMap(), now, a);
    }
  }
  /* the next frame: on Now while the stream moves, once a second with reduced motion or while
     paused, and on Where only while a ring is fading */
  var slowTimer = 0;
  function schedule() {
    if (raf || slowTimer || !deck || document.hidden) return;
    if (cur === 0 && !reduced && !paused()) { raf = requestAnimationFrame(drawDeck); return; }
    if (cur === 1 && (hits.length || tags.length) && !reduced) { raf = requestAnimationFrame(drawDeck); return; }
    if (cur <= 1) slowTimer = setTimeout(function () { slowTimer = 0; kick(); }, 1000);
  }
  function kick() {
    if (deck) { if (!raf) { lastPaint = 0; raf = requestAnimationFrame(drawDeck); } }
    else drawSlots();
  }

  function setIndex(i) {
    idx.forEach(function (a, k) { if (k === i) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
    if (line && idx[i] && idx[i].offsetWidth) {
      var a = idx[i];
      var inset = Math.min(14, a.offsetWidth / 4);
      line.style.transform = 'translateX(' + (a.offsetLeft + inset) + 'px) scaleX(' + Math.max(1, a.offsetWidth - inset * 2) + ')';
      line.style.transition = reduced ? 'none' : 'transform 420ms cubic-bezier(.65,0,.35,1)';
    }
    if (tot) tot.classList.toggle('is-on', i > 0);
  }

  function heading(sec) {
    var id = sec.getAttribute('aria-labelledby');
    return (id && document.getElementById(id)) || sec;
  }
  function focusHead(i) {
    var h = heading(sections[i]);
    if (!h.hasAttribute('tabindex')) h.setAttribute('tabindex', '-1');
    try { h.focus({ preventScroll: true }); } catch (e) { h.focus(); }
  }

  /* the section a move is heading for: the one queued behind the running move, else the current one */
  function target() { return move && pending !== null ? pending : cur; }

  function go(i, opts) {
    opts = opts || {};
    i = clamp(i, 0, sections.length - 1);
    if (!deck) {
      var s = sections[i];
      if (s) { s.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'start' }); if (opts.focus !== false) focusHead(i); }
      return;
    }
    if (move) { pending = i; return; }
    if (i === cur) return;
    var from = cur, to = i, dir = to > from ? 1 : -1;
    var a = sections[from], b = sections[to];
    var morph = !reduced && ((from === 0 && to === 1) || (from === 1 && to === 0));
    var dur = reduced ? 220 : morph ? 1150 : 640;
    move = { from: from, to: to, t0: performance.now(), dur: dur, morph: morph };
    cur = to;
    setIndex(to);
    b.classList.remove('is-off');
    a.classList.add('is-moving'); b.classList.add('is-moving');
    var outK, inK, outO, inO;
    if (reduced) {
      outK = [{ opacity: 1 }, { opacity: 0 }];
      inK = [{ opacity: 0 }, { opacity: 1 }];
      outO = inO = { duration: dur, easing: 'linear', fill: 'both' };
    } else if (morph) {
      outK = [{ opacity: 1, transform: 'translateY(0)' }, { opacity: 0, transform: 'translateY(' + (-dir * 14) + 'px)' }];
      inK = [{ opacity: 0, transform: 'translateY(' + (dir * 18) + 'px)' }, { opacity: 1, transform: 'translateY(0)' }];
      outO = { duration: dur * .4, easing: 'cubic-bezier(.4,0,1,1)', fill: 'both' };
      inO = { duration: dur * .42, delay: dur * .58, easing: 'cubic-bezier(.2,0,0,1)', fill: 'both' };
    } else {
      outK = [{ opacity: 1, transform: 'translateY(0)' }, { opacity: 0, transform: 'translateY(' + (-dir * 32) + 'px)' }];
      inK = [{ opacity: 0, transform: 'translateY(' + (dir * 56) + 'px)' }, { opacity: 1, transform: 'translateY(0)' }];
      outO = { duration: dur * .55, easing: 'cubic-bezier(.4,0,1,1)', fill: 'both' };
      inO = { duration: dur * .7, delay: dur * .3, easing: 'cubic-bezier(.2,0,0,1)', fill: 'both' };
    }
    moveAnims = [a.animate ? a.animate(outK, outO) : null, b.animate ? b.animate(inK, inO) : null];
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    clearTimeout(slowTimer); slowTimer = 0;
    raf = requestAnimationFrame(drawDeck);
    moveTimer = setTimeout(function () {
      moveTimer = 0;
      a.classList.add('is-off');
      endMove();
      kick();
      if (opts.hash !== false) { try { history.replaceState(null, '', '#' + b.id); } catch (e) { /* sandboxed */ } }
      if (opts.focus !== false) focusHead(to);
      if (pending !== null) { var nx = pending; pending = null; if (nx !== cur) go(nx, opts); }
    }, dur + 30);
  }
  function endMove() {
    clearTimeout(moveTimer); moveTimer = 0;
    moveAnims.forEach(function (an) { if (an) an.cancel(); });
    moveAnims = [];
    sections.forEach(function (s) { s.classList.remove('is-moving'); });
    move = null;
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
  }

  /* one gesture, one section: a wheel stream with no gap longer than GAP is one gesture. A new
     gesture during a move is queued behind it, as a key press is. */
  var GAP = 220, lastWheel = 0, armed = true, acc = 0;
  function scrollable(t, dy) {
    var stop = sections[cur];
    for (var e = t; e && e.nodeType === 1 && e !== root; e = e.parentElement) {
      if (e.scrollHeight > e.clientHeight + 1) {
        var oy = getComputedStyle(e).overflowY;
        if ((oy === 'auto' || oy === 'scroll') && (dy > 0 ? e.scrollTop + e.clientHeight < e.scrollHeight - 1 : e.scrollTop > 0)) return true;
      }
      if (e === stop) break;
    }
    return false;
  }
  function onWheel(ev) {
    if (!deck || ev.ctrlKey) return;
    if (!root.contains(ev.target) && ev.target !== document.body && ev.target !== html) return;
    var dy = ev.deltaY * (ev.deltaMode === 1 ? 16 : ev.deltaMode === 2 ? 400 : 1);
    if (Math.abs(dy) < Math.abs(ev.deltaX)) return;
    var now = performance.now(), gap = now - lastWheel;
    lastWheel = now;
    if (gap > GAP) { armed = true; acc = 0; }
    if (!move && scrollable(ev.target, dy)) { armed = false; return; }
    ev.preventDefault();
    if (!armed) return;
    acc += dy;
    if (Math.abs(acc) >= 24) {
      armed = false;
      var base = target();
      var to = clamp(base + (acc > 0 ? 1 : -1), 0, sections.length - 1);
      acc = 0;
      if (to !== base) go(to, { focus: true });
    }
  }
  function typing(t) {
    if (!t || t.nodeType !== 1) return false;
    var tag = t.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || t.isContentEditable;
  }
  function onKey(ev) {
    if (!deck || ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey || typing(ev.target)) return;
    var t = ev.target;
    if (t && t.nodeType === 1 && !root.contains(t) && t !== document.body && t !== html) return;
    var k = ev.key, base = target(), to = null;
    if (k === 'ArrowDown' || k === 'PageDown' || (k === ' ' && !ev.shiftKey)) to = base + 1;
    else if (k === 'ArrowUp' || k === 'PageUp' || (k === ' ' && ev.shiftKey)) to = base - 1;
    else if (k === 'Home') to = 0;
    else if (k === 'End') to = sections.length - 1;
    if (to === null) return;
    if (k === ' ' && t && t.closest && t.closest('button, a, summary, [role="button"]')) return;
    if (t && t.closest && t.closest('.term, ol.chapters') && (k === 'ArrowDown' || k === 'ArrowUp')) return;
    if (!move && k !== 'Home' && k !== 'End' && t && t.nodeType === 1 && scrollable(t, to > cur ? 1 : -1)) return;
    to = clamp(to, 0, sections.length - 1);
    if (to === base) return;
    ev.preventDefault();
    go(to, { focus: true });
  }
  function indexOfHash() {
    var id = (location.hash || '').slice(1);
    for (var i = 0; i < sections.length; i++) if (sections[i].id === id) return i;
    return -1;
  }

  /* the site footer (the honesty line, removal requests, the licence) is the last part of the Feeds
     screen in the deck, where the page cannot scroll to it */
  var ftr = document.querySelector('.ftr'), ftrHome = null;
  function footerIn(on) {
    var feedsIn = $('.hs-feeds .hs-in', root);
    if (!ftr || !feedsIn) return;
    if (on && !ftrHome) { ftrHome = { parent: ftr.parentNode, next: ftr.nextSibling }; feedsIn.appendChild(ftr); }
    else if (!on && ftrHome) { ftrHome.parent.insertBefore(ftr, ftrHome.next); ftrHome = null; }
  }

  function enterDeck() {
    deck = true;
    html.classList.add('home-deck');
    root.classList.add('is-deck');
    footerIn(true);
    var h = indexOfHash();
    cur = h >= 0 ? h : 0;
    sections.forEach(function (s, i) { s.classList.toggle('is-off', i !== cur); });
    removeSlots();
    measure();
    setIndex(cur);
    kick();
    /* once more after the first layout has settled */
    requestAnimationFrame(function () { if (deck) { measure(); kick(); } });
  }
  function leaveDeck() {
    var was = deck;
    endMove();
    pending = null;
    clearTimeout(slowTimer); slowTimer = 0;
    deck = false;
    html.classList.remove('home-deck');
    root.classList.remove('is-deck');
    footerIn(false);
    sections.forEach(function (s) { s.classList.remove('is-off'); });
    makeSlots();
    var t = $('.ln-track', root);
    root.style.removeProperty('--gr');
    if (t) ticks(t, t.clientWidth);
    if (was && sections[cur]) sections[cur].scrollIntoView({ block: 'start' });
  }

  /* anything that changes the space the canvas draws into, without a window resize: the sidebar
     opening, fonts arriving, a row of text wrapping */
  function watchSizes() {
    if (!('ResizeObserver' in window)) return;
    var pend = 0;
    var ro = new ResizeObserver(function () {
      if (pend) return;
      pend = requestAnimationFrame(function () {
        pend = 0;
        if (deck) { if (!move) { measure(); setIndex(cur); } kick(); }
        else drawSlots();
      });
    });
    [vp, $('.now-hero', root), $('.hero-lede', root), $('.now-tot', root), $('.ln-track', root), $('.map', root)]
      .forEach(function (n) { if (n) ro.observe(n); });
  }

  /* ================================================================ the stacked page: one canvas a slot */
  function makeSlots() {
    if (slots) return;
    slots = [];
    [['.now-globe', 'globe'], ['.ln-track', 'lanes'], ['.map', 'map']].forEach(function (d) {
      var box = $(d[0], root);
      if (!box) return;
      var c = el('canvas', 'slot-cv');
      c.setAttribute('aria-hidden', 'true');
      box.appendChild(c);
      var s = { kind: d[1], box: box, cv: c, on: true };
      slots.push(s);
      if ('IntersectionObserver' in window) {
        s.io = new IntersectionObserver(function (es) {
          s.on = es.some(function (e) { return e.isIntersecting; });
          if (s.on) drawSlots();
        }, { rootMargin: '100px 0px' });
        s.io.observe(box);
      }
    });
    drawSlots();
  }
  function removeSlots() {
    if (!slots) return;
    slots.forEach(function (s) { if (s.io) s.io.disconnect(); if (s.cv.parentNode) s.cv.parentNode.removeChild(s.cv); });
    slots = null;
  }
  var slotRaf = 0, slotTimer = 0, slotPaint = 0;
  function drawSlots() {
    if (deck || !slots || document.hidden || slotRaf) return;
    clearTimeout(slotTimer);
    slotRaf = requestAnimationFrame(function () {
      slotRaf = 0;
      if (deck || !slots) return;
      var now = performance.now(), wall = streamNow(), again = false;
      var moving = !reduced && !paused();
      if (moving && now - slotPaint < 30) { drawSlots(); return; }
      slotPaint = now;
      pruneHits(now);
      slots.forEach(function (s) {
        if (!s.on) return;
        var w = s.cv.clientWidth, h = s.cv.clientHeight;
        if (!w || !h) return;
        var ctx = sizeCanvas(s.cv, w, h);
        ctx.clearRect(0, 0, w, h);
        if (s.kind === 'globe') {
          /* the glow is sized to end inside the slot, so its box never cuts it */
          drawGlobe(ctx, { cx: w / 2, cy: h / 2, r: Math.min(w, h) / 2 / 1.34, halo: 1.32, pins: 3 }, now, 1);
          if (moving) again = true;
        } else if (s.kind === 'lanes') {
          drawStream(ctx, { x0: 1, y: 0, h: h - 12, x60: w, xEnd: w, dimX: null }, wall, 1);
          if (moving) again = true;
        } else {
          drawMap(ctx, buildMap('slot', { x: 0, y: 0, w: w, h: h }), now, 1);
          if (hits.length && moving) again = true;
        }
      });
      if (again) drawSlots();
      else slotTimer = setTimeout(drawSlots, 1000);
    });
  }

  /* ================================================================ the bar */
  var minN = null, laneN = [], live = false;
  function bootBar() {
    var clock = $('#hb-clock'), lnClock = $('#ln-clock'), btn = $('#hb-pause');
    function tick() {
      var t = hms(new Date());
      if (clock) clock.textContent = t + ' UTC';
      if (lnClock) lnClock.textContent = t;
      updateMinute();
    }
    tick();
    var tm = setInterval(tick, 1000);
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) { clearInterval(tm); tm = 0; } else if (!tm) { tick(); tm = setInterval(tick, 1000); }
    });
    if (btn) {
      btn.hidden = false;
      var label = function () {
        var p = paused();
        btn.textContent = p ? 'Resume live' : 'Pause live';
        btn.setAttribute('aria-pressed', p ? 'true' : 'false');
      };
      label();
      btn.addEventListener('click', function () {
        var U = window.UNV;
        if (U && typeof U.setPaused === 'function') U.setPaused(!paused());
        else {
          var p = !paused();
          html.classList.toggle('is-paused', p);
          html.classList.toggle('paused', p);
          document.dispatchEvent(new CustomEvent('unv:pause', { detail: { paused: p, from: 'home' } }));
        }
        label();
      });
      document.addEventListener('unv:pause', function () { label(); kick(); if (!paused()) flushHeld(); });
    }
    root.addEventListener('click', function (ev) {
      var a = ev.target.closest ? ev.target.closest('a[data-go]') : null;
      if (!a || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
      var i = Number(a.getAttribute('data-go'));
      if (!isFinite(i) || !deck) return;
      ev.preventDefault();
      go(i, { focus: true });
    });
  }

  /* the lane counts and "in the last minute", from the marks */
  function updateMinute() {
    var now = streamNow();
    pruneMarks(now);
    var c = [0, 0, 0];
    for (var i = 0; i < marks.length; i++) {
      var age = now - marks[i].t;
      if (age < STREAM && age > -2000) c[marks[i].lane] += 1;
    }
    for (var l = 0; l < 3; l++) if (laneN[l]) {
      laneN[l].textContent = nfmt(c[l]);
      if (laneN[l].parentNode) laneN[l].parentNode.classList.toggle('is-zero', !c[l]);
    }
    if (minN) minN.textContent = nfmt(c[0] + c[1] + c[2]);
  }
  /* The page can be served from a copy built up to a minute and a half ago, so its marks may not
     reach the present. Until the first read of the newest events answers, the minute's counts are
     shown muted, so a short count is not read as a quiet minute. */
  function settled(on) {
    [minN].concat(laneN).forEach(function (n) { if (n) n.classList.toggle('is-settling', !on); });
  }

  /* ================================================================ Incoming */
  var chip = 'all';
  function whoNode(r) {
    var href = visitorHref(r.href);
    var who = el(href ? 'a' : 'span', 'who');
    if (href) who.setAttribute('href', href);
    who.appendChild(el('span', 'mono', r.ip24));
    if (r.iso) { who.appendChild(document.createTextNode(' ')); who.appendChild(el('span', 'cc', r.iso)); }
    return who;
  }
  function rowNode(r, fresh) {
    var fam = r.fam || 'scan';
    var li = el('li', 'inc-row' + (fresh ? ' is-new' : ''));
    li.setAttribute('data-fam', fam);
    li.setAttribute('data-chip', chipOf(fam));
    var t = el('time', 'inc-t mono', r.t);
    if (typeof r.ts === 'number' && isFinite(r.ts)) t.setAttribute('datetime', new Date(r.ts * 1000).toISOString().replace('.000', ''));
    li.appendChild(t);
    var box = el('span', 'inc-who');
    box.appendChild(whoNode(r));
    li.appendChild(box);
    var ink = r.ink === 'shell' || r.ink === 'exploit' ? ' is-' + r.ink : '';
    var what = el('span', 'inc-what' + ink);
    what.appendChild(el('span', 'inc-p', r.proto_label));
    what.appendChild(document.createTextNode(' '));
    what.appendChild(el('span', 'inc-x mono', r.what));
    var n = Number(r.count) || 1, distinct = Number(r.distinct) || 1;
    if (fam === 'shell' && distinct > 1) { what.appendChild(document.createTextNode(' ')); what.appendChild(el('span', 'inc-n', nfmt(n) + ' commands')); }
    else if (n > 1) { what.appendChild(document.createTextNode(' ')); what.appendChild(el('span', 'inc-n', 'x' + nfmt(n))); }
    li.appendChild(what);
    return li;
  }
  function applyFilter() {
    var list = $('#lfeed'), none = $('#lfeed-none');
    if (!list) return;
    var shown = 0;
    $$('.inc-row', list).forEach(function (li) {
      var on = chip === 'all' || li.getAttribute('data-chip') === chip;
      li.hidden = !on;
      if (on) shown += 1;
    });
    if (none) none.hidden = shown > 0 || !$('.inc-row', list);
  }
  function bootChips() {
    var bar = $('.fchips', root);
    if (!bar) return;
    bar.hidden = false;
    bar.addEventListener('click', function (e) {
      var b = e.target.closest ? e.target.closest('button[data-chip]') : null;
      if (!b) return;
      chip = b.getAttribute('data-chip');
      $$('button[data-chip]', bar).forEach(function (x) { x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
      applyFilter();
    });
  }
  function stampOf(ts) { var d = new Date(Number(ts) * 1000); return isFinite(d.getTime()) ? d : null; }

  var held = [];
  function flushHeld() { held.splice(0).forEach(function (r) { feed.add(r); }); }
  var feed = (function () {
    var list = $('#lfeed');
    var box = list ? list.parentNode : null;
    var inc = $('.inc', root);
    var url = inc ? inc.getAttribute('data-poll') : null;
    var top = null, pending = [], timer = null, known = null, heldRows = null;
    /* a visitor reading or tabbing through the list: new rows wait, so focus and place are kept */
    function holding() {
      if (!box) return false;
      var a = document.activeElement;
      return (a && a !== box && box.contains(a)) || box.matches(':hover');
    }
    function release() {
      if (holding()) return;
      if (heldRows) { var d = heldRows; heldRows = null; applyRows(d, true); }
      if (pending.length && !timer) timer = setTimeout(flush, 60);
    }
    if (box) { box.addEventListener('focusout', function () { setTimeout(release, 0); }); box.addEventListener('pointerleave', release); }
    function key(r) { return r.fam === 'shell' ? r.ip24 + '|' + r.proto + '|shell' : [r.ip24, r.proto, r.fam, r.what, r.sub].join('|'); }
    function flush() {
      timer = null;
      if (!list || !pending.length || document.hidden) return;
      if (holding()) { timer = setTimeout(flush, 1000); return; }
      var stick = box ? box.scrollTop < 40 : true;
      pending.forEach(function (r) {
        var k = key(r);
        var t = hms(stampOf(r.ts) || new Date());
        var row = { ts: r.ts, t: t, proto: r.proto, proto_label: r.proto_label, ip24: r.ip24, iso: r.iso, href: r.href,
          fam: r.fam, ink: r.ink, what: r.what, sub: r.sub, count: 1, distinct: 1 };
        if (top && top.key === k && r.ts - top.last <= 60) {
          top.count += 1; top.last = r.ts;
          if (r.fam === 'shell') top.cmds[r.what] = 1;
          row.count = top.count; row.distinct = Object.keys(top.cmds).length;
          var n = rowNode(row, false);
          list.replaceChild(n, top.node);
          top.node = n;
          return;
        }
        var node = rowNode(row, !reduced && !paused());
        var empty = $('.inc-empty', list);
        if (empty) list.removeChild(empty);
        list.insertBefore(node, list.firstChild);
        top = { key: k, last: r.ts, count: 1, cmds: {}, node: node };
        if (r.fam === 'shell') top.cmds[r.what] = 1;
      });
      pending = [];
      while (list.children.length > conf.max) list.removeChild(list.lastChild);
      if (stick && box) box.scrollTop = 0;
      applyFilter();
    }
    function sig(r) { return [r.ts, r.ip24, r.proto, r.fam, r.what, r.count].join('|'); }
    function applyRows(d, mark) {
      if (!list || !d || !Array.isArray(d.rows)) return;
      if (holding()) { heldRows = d; return; }
      var old = known || {};
      var first = known === null || !mark;
      known = {};
      d.rows.forEach(function (r) { known[sig(r)] = 1; });
      var frag = document.createDocumentFragment();
      d.rows.forEach(function (r) { frag.appendChild(rowNode(r, !first && !old[sig(r)] && !reduced && !paused())); });
      var st = box ? box.scrollTop : 0;
      while (list.firstChild) list.removeChild(list.firstChild);
      if (!d.rows.length) list.appendChild(el('li', 'inc-empty', 'Nothing has been recorded yet.'));
      list.appendChild(frag);
      if (box) box.scrollTop = st;
      top = null;
      applyFilter();
    }
    return {
      url: url,
      add: function (r) {
        if (paused()) { held.push(r); if (held.length > conf.max) held.shift(); return; }
        pending.push(r);
        if (pending.length > conf.max * 4) pending.splice(0, pending.length - conf.max * 4);
        if (!timer && !document.hidden) timer = setTimeout(flush, 250);
      },
      /* the rows and the stream read again from the server: on load, with no socket, after a hidden tab.
         mark === null: the stream only */
      refill: function (mark, tries) {
        if (!samePath(url)) { settled(true); return; }
        tries = tries || 0;
        getJSON(url).then(function (d) {
          if (!d) {
            /* a slow or failed read is tried again, a little later each time */
            if (tries < 5) setTimeout(function () { feed.refill(mark, tries + 1); }, 1500 * Math.pow(2, tries));
            return;
          }
          if (Array.isArray(d.marks) && typeof d.as_of === 'number') { seedMarks(d.marks, d.as_of); settled(true); updateMinute(); kick(); }
          if (mark !== null) applyRows(d, mark);
        });
      }
    };
  })();

  /* ================================================================ live numbers */
  /* a number in a section the deck is not showing, or in the bar before the first screen is left */
  function onScreen(node) {
    if (!deck) return true;
    if (node.closest && node.closest('.hd-bar')) return cur > 0;
    var s = sections[cur];
    return !!(s && s.contains(node)) || !!move;
  }
  function counterAnim(node, fmt) {
    var shown = null, target = null, from = 0, t0 = 0, rf = 0;
    function paint(v) { node.textContent = fmt(v); }
    function step(now) {
      rf = 0;
      var f = Math.min(1, (now - t0) / 450);
      var e = 1 - Math.pow(1 - f, 3);
      shown = Math.round(from + (target - from) * e);
      paint(shown);
      if (f < 1) rf = requestAnimationFrame(step);
    }
    return {
      set: function (v) {
        if (typeof v !== 'number' || !isFinite(v)) return;
        if (shown === null) { var m = Number(String(node.textContent).replace(/[^0-9]/g, '')); shown = isFinite(m) ? m : v; }
        if (v === target || (target === null && v === shown)) return;
        target = v;
        if (reduced || paused() || document.hidden || !onScreen(node) || Math.abs(v - shown) > 5000) { shown = v; if (rf) cancelAnimationFrame(rf); rf = 0; paint(v); return; }
        from = shown; t0 = performance.now();
        if (!rf) rf = requestAnimationFrame(step);
      },
      value: function () { return target !== null ? target : shown; }
    };
  }

  /* the three 24 hour counters: the server's figures plus what arrived after their build */
  function bootCounters() {
    var row = $('.c3-row', root);
    var built = row ? Number(row.getAttribute('data-built')) : NaN;
    var url = feed.url;
    var items = {};
    $$('.c3[data-c]', root).forEach(function (c) {
      var n = $('.c3-n .num, .c3-n a, .c3-n span', c) || $('.c3-n', c);
      var h = $('.c3-h .num, .c3-h a, .c3-h span', c);
      var v = Number(String(n.textContent).replace(/[^0-9]/g, ''));
      var key = c.getAttribute('data-c');
      /* the same three figures stand on the first screen, and move with these */
      var tw = $('.nc-n[data-cm="' + key + '"]', root), th = $('.nc-h[data-cm="' + key + '"] .num', root);
      items[key] = { box: c, anim: counterAnim(n, nfmt), twin: tw ? counterAnim(tw, nfmt) : null, base: isFinite(v) ? v : 0, log: [], hosts: h, hosts2: th };
    });
    var at = isFinite(built) ? built : Date.now() / 1000;
    function show(key) {
      var it = items[key];
      if (!it) return;
      var extra = 0;
      for (var i = 0; i < it.log.length; i++) if (it.log[i][0] > at) extra += it.log[i][1];
      it.anim.set(it.base + extra);
      if (it.twin) it.twin.set(it.base + extra);
    }
    function bump(key, ts, n) {
      var it = items[key];
      if (!it || !n) return;
      it.log.push([ts, n]);
      if (it.log.length > 20000) it.log.splice(0, it.log.length - 20000);
      show(key);
      if (!reduced && !paused()) { it.box.classList.remove('is-bump'); void it.box.offsetWidth; it.box.classList.add('is-bump'); }
    }
    return {
      add: function (k, pairs, proto) {
        var ts = Number(k.ts) || Date.now() / 1000;
        bump('all', ts, 1);
        if (k.kind === 'attack' && get(pairs, 'exploit')) bump('exploit', ts, 1);
        if (proto === 'IIS' || proto === 'TNET' || proto === 'SSH') {
          var n = 0;
          pairs.forEach(function (p) { if (p[0] === 'shell') n += 1; });
          bump('shell', ts, n);
        }
      },
      resync: function () {
        if (!samePath(url)) return;
        getJSON(url).then(function (d) {
          if (!d || !Array.isArray(d.strip) || typeof d.strip_as_of !== 'number' || d.strip_as_of < at) return;
          at = d.strip_as_of;
          d.strip.forEach(function (c) {
            var it = c && items[c.key];
            if (!it || typeof c.value !== 'number') return;
            it.base = c.value;
            it.log = it.log.filter(function (e) { return e[0] > at; });
            if (it.hosts && typeof c.hosts === 'number') it.hosts.textContent = nfmt(c.hosts);
            if (it.hosts2 && typeof c.hosts === 'number') it.hosts2.textContent = nfmt(c.hosts);
            show(c.key);
          });
        });
      }
    };
  }

  function bootLive() {
    var box = $('.now-tot', root);
    if (!box) return;
    var wsPath = box.getAttribute('data-ws'), statsUrl = box.getAttribute('data-stats');
    var totalN = $('#home-total'), barN = $('#hb-tot-n'), dot = $('#hb-dot'), say = $('#hb-st');
    var total = totalN ? counterAnim(totalN, nfmt) : null;
    var barTotal = barN ? counterAnim(barN, nfmt) : null;
    var counters = bootCounters();
    function setTotal(v) { if (total) total.set(v); if (barTotal) barTotal.set(v); }
    /* the dot, and a word when the page is not live: reconnecting, or reading every 10 seconds */
    function status(up, word) {
      live = !!up;
      if (dot) dot.classList.toggle('is-up', !!up);
      if (say) say.textContent = up ? '' : (word || '');
    }

    function onKnock(k) {
      if (!k || typeof k !== 'object') return;
      var pairs = pairsOf(k);
      var d = describe(k, pairs);
      var proto = str(k.proto, 12);
      var ip = str(k.ip, 45);
      var iso = str(k.iso, 2) === 'XX' ? '' : str(k.iso, 2);
      var href = typeof k.vkey === 'string' && /^[a-z2-7]{16}$/.test(k.vkey) ? '/ip/' + k.vkey : null;
      var ts = Number(k.ts) || Date.now() / 1000;
      if (typeof k.total === 'number') setTotal(Math.max(k.total, (total && total.value()) || 0));
      counters.add(k, pairs, proto);
      if (!ip) return;
      if (!paused() && ts > seedAsOf) {
        marks.push({ t: Date.now(), s: ts, lane: laneOf(d.fam), hot: d.ink === 'exploit', live: true });
        addHit({ lat: k.lat, lng: k.lng, kind: d.ink || 'conn',
          tag: ip + '  ' + (str(conf.protos[proto] || proto, 12) + ' ' + str(d.what, 60)).trim() });
        kick();
      }
      feed.add({ ts: ts, proto: proto, proto_label: str(conf.protos[proto] || proto, 12),
        ip24: ip, iso: iso, href: href, fam: d.fam, ink: d.ink, what: d.what, sub: d.sub });
    }

    /* the fallback, with no socket: real reads every 10 seconds, nothing made up between them */
    var poll = null, busy = false;
    function pollOnce() {
      if (busy || document.hidden) return;
      if (samePath(statsUrl)) {
        busy = true;
        getJSON(statsUrl).then(function (d) {
          busy = false;
          if (d && typeof d.total === 'number') setTotal(d.total);
        });
      }
      feed.refill(true);
    }
    function startPolling() {
      if (poll) return;
      status(false, 'updates every 10 s');
      pollOnce();
      poll = setInterval(pollOnce, POLL);
    }
    function stopPolling() { if (poll) { clearInterval(poll); poll = null; } }

    var ws = null, attempt = 0, retry = null, opened = false, hideTimer = null, closedForHide = false;
    function connect() {
      clearTimeout(retry); retry = null;
      if (!samePath(wsPath) || !('WebSocket' in window)) { startPolling(); return; }
      var proto = location.protocol === 'https:' ? 'wss' : 'ws';
      try { ws = new WebSocket(proto + '://' + location.host + wsPath); } catch (e) { startPolling(); return; }
      ws.onopen = function () { attempt = 0; opened = true; stopPolling(); status(true); };
      ws.onmessage = function (ev) {
        var msg;
        try { msg = JSON.parse(ev.data); } catch (e) { return; }
        if (!msg) return;
        if (msg.type === 'init' && msg.data && typeof msg.data === 'object') {
          if (typeof msg.data.total === 'number') setTotal(msg.data.total);
          return;
        }
        if (msg.type === 'knock') onKnock(msg.data);
      };
      ws.onclose = function () {
        ws = null;
        status(false, closedForHide ? '' : 'reconnecting');
        if (closedForHide) return;
        attempt += 1;
        if (!opened && attempt >= 3) { startPolling(); return; }
        if (navigator.onLine === false) { status(false, 'offline'); return; }
        var wait = Math.min(30000, 1000 * Math.pow(2, attempt)) * (0.5 + Math.random() * 0.5);
        retry = setTimeout(connect, wait);
      };
      ws.onerror = function () { try { ws.close(); } catch (e) { /* closing */ } };
    }
    window.addEventListener('online', function () { if (!ws && !poll && !closedForHide) connect(); });
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        clearTimeout(hideTimer);
        hideTimer = setTimeout(function () { if (ws) { closedForHide = true; try { ws.close(); } catch (e) { /* closing */ } } }, 60000);
        return;
      }
      clearTimeout(hideTimer);
      kick();
      if (closedForHide) { closedForHide = false; feed.refill(false); counters.resync(); connect(); }
    });
    setInterval(function () { if (!document.hidden) counters.resync(); }, RESYNC);
    connect();
  }

  /* ================================================================ smaller pieces */
  function ago(s) {
    s = Math.max(0, Math.round(s));
    return s < 60 ? s + ' s ago' : s < 5400 ? Math.max(1, Math.floor(s / 60)) + ' min ago' : Math.round(s / 3600) + ' h ago';
  }
  function bootAgo() {
    var items = $$('time[data-ago]', root);
    if (!items.length) return;
    every(function () {
      var now = Date.now();
      items.forEach(function (t) {
        var at = Date.parse(t.getAttribute('datetime') || '');
        if (isFinite(at)) t.textContent = ago((now - at) / 1000);
      });
    });
  }

  function bootChart() {
    var box = $('.chart', root);
    var read = box && $('.ch-read', box);
    if (!box || !read) return;
    var vals = String(box.getAttribute('data-values') || '').split(',').map(Number);
    var start = Number(box.getAttribute('data-start')), step = Number(box.getAttribute('data-step'));
    if (!vals.length || !isFinite(start) || !isFinite(step) || step <= 0) return;
    var rects = {};
    $$('rect.bar', box).forEach(function (r) { rects[Math.floor(Number(r.getAttribute('x')))] = r; });
    var lit = null;
    var svg = $('.ch-svg', box);
    box.addEventListener('pointermove', function (e) {
      var rect = (svg || box).getBoundingClientRect();
      if (!rect.width) return;
      var i = Math.min(vals.length - 1, Math.max(0, Math.floor((e.clientX - rect.left) / rect.width * vals.length)));
      if (lit) lit.classList.remove('is-hover');
      lit = rects[i] || null;
      if (lit) lit.classList.add('is-hover');
      read.textContent = hms(new Date((start + i * step) * 1000)).slice(0, 5) + ' UTC: ' + nfmt(vals[i]) + (vals[i] === 1 ? ' event' : ' events');
    });
    box.addEventListener('pointerleave', function () { if (lit) lit.classList.remove('is-hover'); lit = null; read.textContent = ''; });
  }

  /* a visitor on a decoy shell right now, from chrome.js's "shell:now" */
  function bootShellNow() {
    var band = $('[data-shell-now]', root);
    if (!band) return;
    var ip = $('#shnow-ip', band), cc = $('#shnow-cc', band), cnt = $('#shnow-n', band);
    document.addEventListener('shell:now', function (ev) {
      var d = ev.detail;
      if (!d || typeof d !== 'object') return;
      if (d.live !== true) { band.hidden = true; return; }
      var addr = typeof d.ip === 'string' ? d.ip.slice(0, 45) : '';
      var key = typeof d.key === 'string' && /^[a-z2-7]{16}$/.test(d.key) ? d.key : '';
      if (ip) {
        ip.textContent = addr || 'an address that is not shown';
        if (key && addr) ip.setAttribute('href', '/ip/' + key); else ip.removeAttribute('href');
      }
      if (cc) cc.textContent = typeof d.country === 'string' && d.country ? d.country.slice(0, 40) : '';
      var n = Number(d.commands) || 0;
      if (cnt) cnt.textContent = n ? nfmt(n) + (n === 1 ? ' command so far' : ' commands so far') : (d.loader ? 'sent a loader' : 'no commands yet');
      band.hidden = false;
    });
  }

  /* ================================================================ boot */
  function bootLand() {
    var src = typeof data.land === 'string' ? data.land : '';
    if (!/^\/static\/ds\/land-dots-fine\.json(\?v=[0-9a-f]{1,16})?$/.test(src)) src = '/static/ds/land-dots-fine.json';
    /* the fine land, tried twice; then the Live page's coarser land, so the globe is never empty */
    var tries = [src, src, '/static/ds/land-dots.json'];
    function next(i) {
      if (i >= tries.length) return;
      fetch(tries[i], { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; })
        .then(function (doc) {
          var L = buildLand(doc);
          if (L && L.n) { land = L; mapCache = {}; kick(); } else setTimeout(function () { next(i + 1); }, 1200);
        })
        .catch(function () { setTimeout(function () { next(i + 1); }, 1200); });
    }
    next(0);
    /* the newest located events light the globe once, oldest first, so it never starts still */
    var evs = Array.isArray(data.events) ? data.events.slice(-12) : [];
    if (!reduced) evs.forEach(function (e, i) { setTimeout(function () { if (!paused()) { addHit(e); kick(); } }, 600 + i * 380); });
  }

  /* The session's screen is as tall as its whole transcript, never taller, so a short session does
     not sit in a mostly empty black box; a long one is cut to the room there is and scrolls. Measured
     with every row shown, then the replay's state is put back. */
  function fitTerm() {
    var pane = $('.ses-term .term', root), sc = pane && $('.term-screen', pane);
    if (!sc) return;
    var armed = pane.classList.contains('is-armed');
    pane.style.removeProperty('--ses-full');
    if (armed) pane.classList.remove('is-armed');
    sc.style.height = 'auto';
    sc.style.flex = 'none';
    var h = sc.scrollHeight;
    sc.style.removeProperty('height');
    sc.style.removeProperty('flex');
    if (armed) pane.classList.add('is-armed');
    if (h > 0) pane.style.setProperty('--ses-full', (h + 2) + 'px');
  }

  function chooseMode() {
    fitTerm();
    var want = !!(deckQ && deckQ.matches);
    if (want && !deck) enterDeck();
    else if (!want && (deck || !slots)) leaveDeck();
    else if (deck) { measure(); setIndex(cur); kick(); }
    else drawSlots();
  }

  function bootPlaceBars() {
    $$('.np-bar i[data-w]', root).forEach(function (b) {
      var w = Number(b.getAttribute('data-w'));
      if (isFinite(w)) b.style.width = clamp(w, 0, 100) + '%';
    });
  }

  function boot() {
    minN = $('#home-min');
    laneN = [$('#ln-n0'), $('#ln-n1'), $('#ln-n2')];
    seedMarks(data.marks, 0);
    /* a copy of the page built more than a few seconds ago: its minute is incomplete until the read */
    if (typeof data.now === 'number' && Date.now() / 1000 - data.now > 5 && samePath(feed.url)) settled(false);
    bootBar();
    bootChips();
    bootPlaceBars();
    bootLive();
    bootAgo();
    bootChart();
    bootShellNow();
    bootLand();
    feed.refill(null);
    chooseMode();
    if (deckQ && deckQ.addEventListener) deckQ.addEventListener('change', chooseMode);
    var rt = 0;
    window.addEventListener('resize', function () { clearTimeout(rt); rt = setTimeout(chooseMode, 120); });
    window.addEventListener('wheel', onWheel, { passive: false });
    window.addEventListener('keydown', onKey);
    window.addEventListener('hashchange', function () { var h = indexOfHash(); if (h >= 0 && deck) go(h, { hash: false }); });
    if (mq && mq.addEventListener) mq.addEventListener('change', function () { reduced = mq.matches; kick(); });
    document.addEventListener('visibilitychange', function () { if (!document.hidden) kick(); });
    /* the stacked page: the index follows the section in view */
    if ('IntersectionObserver' in window) {
      var io = new IntersectionObserver(function (es) {
        if (deck) return;
        es.forEach(function (e) { if (e.isIntersecting) setIndex(Number(e.target.getAttribute('data-i')) || 0); });
      }, { rootMargin: '-45% 0px -50% 0px' });
      sections.forEach(function (s) { io.observe(s); });
    }
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { fitTerm(); if (deck) { measure(); setIndex(cur); kick(); } });
    watchSizes();
    startTimers();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
