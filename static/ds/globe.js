/* Uninvited Intel: globe.js. A replay of recorded events on a dot-matrix globe.

   Markup the server renders (the page is complete without this file):

     <figure class="globe-fig" data-globe data-events="globe-events"
             data-land="/static/ds/land-dots.json">
       <div class="globe-wrap">
         <span class="globe-pill">Replay</span>
         <div class="globe-box"></div>            reserves a square
       </div>
       <figcaption class="globe-cap"> the legend (a list), a hidden .globe-pause
         button and the note that says it is a replay of the newest N events </figcaption>
     </figure>
     <script type="application/json" id="globe-events">{"events": [...], "sensor": {...} | null}</script>

   Instead of data-events, data-src may name a same-origin path that answers
   the same object (or a bare list of events).

   Event: {ts, lat, lng, kind: "conn" | "shell" | "exploit", proto, ip24, iso}.
   ip24 is the visitor's address; it only keeps one address on one spot.

   Sensor: {label, lat, lon}, the decoy server's city as the operator set it
   (site.sensor), already rounded to whole degrees by the server. Without it
   there is no sensor mark and no arcs: a location is never guessed.

   Ink, the same three kinds the legend names: grey for a connection, amber
   when the visitor typed a command, red with a ring for a named exploit. The
   decoy server is decoy blue. One dot per address, bigger for an address that
   sent more events, the most serious kind it reached on top. The newest few
   addresses breathe slowly. Arcs, only when the sensor is set, run from the
   replayed visitor to the sensor and fade.

   Motion: a slow spin, events replayed in recorded order on a loop. It stops
   when the globe is off screen, the tab is hidden, the Pause button is pressed
   or the page dispatches "unv:motion" with {detail: {paused: true}}. Under
   reduced motion it draws one still frame with every point.

   Each replayed event is announced as a "globe:event" CustomEvent on the
   figure, with the event as detail, for a list beside the globe to follow.

   Live: once mounted the figure gets "globe:ready" with the handle as detail.
   handle.push(event) lands an event that has just been recorded (same shape);
   the replay stops at the first one and the globe shows only arrivals. */

var RAD = Math.PI / 180;
var KINDS = { conn: 1, shell: 2, exploit: 3 };     /* also the order of seriousness */
var ALPHA_STEPS = 8;
var NEWEST = 4;                                    /* addresses that breathe */
var MAX_LIVE = 1500;                               /* events kept once live ones arrive */
var MAX_SPOTS = 4000;

var landPromise = null;
function loadLand(url) {
  if (!landPromise) {
    landPromise = fetch(url, { credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('land ' + r.status); return r.json(); })
      .then(expandLand)
      .catch(function () { landPromise = null; return null; });
  }
  return landPromise;
}

/* Runs to sines and cosines, once. Row: [lat, dl, start, len, start, len, ...] */
function expandLand(m) {
  if (!m || m.v !== 1 || !Array.isArray(m.rows)) return null;
  var lat = [], lng = [];
  m.rows.forEach(function (row) {
    for (var k = 2; k + 1 < row.length; k += 2) {
      for (var i = row[k]; i < row[k] + row[k + 1]; i++) { lat.push(row[0]); lng.push(-180 + i * row[1]); }
    }
  });
  var n = lat.length;
  var d = { n: n, sp: new Float32Array(n), cp: new Float32Array(n), sl: new Float32Array(n), cl: new Float32Array(n),
    px: new Float32Array(n), py: new Float32Array(n), bk: new Uint8Array(n) };
  for (var q = 0; q < n; q++) {
    var p = lat[q] * RAD, l = lng[q] * RAD;
    d.sp[q] = Math.sin(p); d.cp[q] = Math.cos(p); d.sl[q] = Math.sin(l); d.cl[q] = Math.cos(l);
  }
  return d;
}

function cssVar(name, fallback) {
  var v = getComputedStyle(document.documentElement).getPropertyValue(name);
  return (v && v.trim()) || fallback;
}
function hash(s) {
  var h = 2166136261;
  for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}
function num(v) { return typeof v === 'number' && isFinite(v); }

/* The decoy server's place, or null. Only what the server wrote: never guessed. */
export function readSensor(data) {
  var s = data && !Array.isArray(data) ? data.sensor : null;
  if (!s || typeof s.label !== 'string' || !s.label.trim() || !num(s.lat) || !num(s.lon)) return null;
  if (Math.abs(s.lat) > 90 || Math.abs(s.lon) > 180) return null;
  return { label: s.label.trim().slice(0, 40), lat: s.lat, lng: s.lon };
}

/* Keep only well-formed events, oldest first. Events from one address share one spot (with a fixed
   jitter, so a city does not stack into one dot); a spot grows with the events it holds. */
export function prepareEvents(list) {
  if (list && !Array.isArray(list) && Array.isArray(list.events)) list = list.events;
  if (!Array.isArray(list)) return [];
  return list.filter(function (e) {
    return e && num(e.lat) && num(e.lng) && Math.abs(e.lat) <= 90 && Math.abs(e.lng) <= 180;
  }).slice().sort(function (a, b) { return (a.ts || 0) - (b.ts || 0); }).map(function (e) {
    return { e: e, kind: KINDS[e.kind] ? e.kind : 'conn', spot: null };
  });
}

function spotKey(x) {
  return String(x.e.ip24 || '') + '|' + (x.e.iso || '') + '|' + (x.e.ip24 ? '' : x.e.lat + ',' + x.e.lng);
}
function newSpot(key, x) {
  var k = hash(key);
  return { key: key, lat: x.e.lat + ((k % 97) / 97 - 0.5) * 0.9, lng: x.e.lng + ((Math.floor(k / 97) % 89) / 89 - 0.5) * 1.4,
    n: 0, kind: 'conn', last: -1, born: -1, newest: false };
}
function bySeriousness(a, b) { return KINDS[a.kind] - KINDS[b.kind] || a.n - b.n; }

export function spotsOf(evs) {
  var by = {}, out = [];
  evs.forEach(function (x, i) {
    var key = spotKey(x);
    var s = by[key];
    if (!s) {
      s = by[key] = newSpot(key, x);
      out.push(s);
    }
    s.n += 1;
    if (KINDS[x.kind] > KINDS[s.kind]) s.kind = x.kind;
    s.last = i;
    x.spot = s;
  });
  /* the newest few addresses, by their newest event */
  out.slice().sort(function (a, b) { return b.last - a.last; }).slice(0, NEWEST).forEach(function (s) { s.newest = true; });
  /* the serious ones drawn last, so they sit on top */
  out.sort(bySeriousness);
  return out;
}

/* dot radius in CSS pixels: 1 event 2.2, 4 events 4, 16 or more 5.8 */
export function radiusOf(n) { return 2.2 + 0.9 * Math.min(4, Math.log2(Math.max(1, n))); }

/* Start the view over the middle of the points (and the sensor), so the first frame shows them. */
function centreOf(spots, sensor) {
  var x = 0, y = 0, z = 0;
  function add(lat, lng, w) { var p = lat * RAD, l = lng * RAD; x += w * Math.cos(p) * Math.cos(l); y += w * Math.cos(p) * Math.sin(l); z += w * Math.sin(p); }
  spots.forEach(function (s) { add(s.lat, s.lng, 1); });
  if (sensor) add(sensor.lat, sensor.lng, Math.max(1, spots.length * 0.35));
  if (!spots.length && !sensor) return { lat: 24, lng: 10 };
  var lat = Math.atan2(z, Math.sqrt(x * x + y * y)) / RAD, lng = Math.atan2(y, x) / RAD;
  return { lat: Math.max(-10, Math.min(30, lat)), lng: lng };
}

export function mountGlobe(fig, data, opts) {
  opts = opts || {};
  var box = fig.querySelector('.globe-box') || fig;
  var reduced = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  var coarse = !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
  var DPR_CAP = coarse ? 1.5 : 2;
  var FRAME_MS = coarse ? 50 : 33;          /* about 20 fps on phones, 30 elsewhere */

  var canvas = document.createElement('canvas');
  canvas.className = 'globe-canvas';
  canvas.setAttribute('role', 'img');
  canvas.setAttribute('aria-label', opts.aria || fig.getAttribute('data-aria') ||
    'Globe replaying recorded events, placed by the location of each connecting address');
  box.textContent = '';
  box.appendChild(canvas);
  box.classList.add('globe');
  var ctx = canvas.getContext('2d');

  var evs = prepareEvents(data);
  var spots = spotsOf(evs);
  var sensor = readSensor(data);
  var view = centreOf(spots, sensor);
  var spin = opts.rotate === undefined ? 1.8 : opts.rotate;
  var land = null;

  var COL = {
    conn: cssVar('--viz-4', '#c4c4c8'),
    shell: cssVar('--shell', '#f5a524'),
    exploit: cssVar('--signal-text', '#ef4444'),
    sensor: cssVar('--decoy', '#38bdf8')
  };
  var LINE = cssVar('--decoy-line', 'rgba(56,189,248,.36)');
  var TEXT = cssVar('--t-1', '#f2f2f0'), TEXT2 = cssVar('--t-3', '#9a9a9f');
  var FONT = cssVar('--font-sans', 'system-ui, sans-serif');
  var LAND = [];
  for (var a = 0; a < ALPHA_STEPS; a++) LAND.push('rgba(214,214,222,' + (0.08 + 0.28 * (a + 0.5) / ALPHA_STEPS).toFixed(3) + ')');

  var W = 0, H = 0, R = 0, cx = 0, cy = 0, sp0 = 0, cp0 = 0, sl0 = 0, cl0 = 0;
  function setView() { sp0 = Math.sin(view.lat * RAD); cp0 = Math.cos(view.lat * RAD); sl0 = Math.sin(view.lng * RAD); cl0 = Math.cos(view.lng * RAD); }
  /* unit vector in view space: x right, y up, z toward the reader */
  function v3(lat, lng) {
    var p = lat * RAD, l = lng * RAD, sp = Math.sin(p), cp = Math.cos(p);
    var sdl = Math.sin(l) * cl0 - Math.cos(l) * sl0, cdl = Math.cos(l) * cl0 + Math.sin(l) * sl0;
    return [cp * sdl, cp0 * sp - sp0 * cp * cdl, sp0 * sp + cp0 * cp * cdl];
  }
  function ring(x, y, r) { ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); }

  var nowS = 0, landedAt = -99;
  function drawSensor(T) {
    if (!sensor || T[2] <= 0) return;
    var depth = Math.min(1, T[2] * 2.5);
    var x = cx + R * T[0], y = cy - R * T[1];
    ctx.globalAlpha = 0.14 * depth; ctx.fillStyle = COL.sensor; ring(x, y, 11); ctx.fill();
    ctx.globalAlpha = 0.75 * depth; ctx.strokeStyle = COL.sensor; ctx.lineWidth = 1.2; ring(x, y, 7); ctx.stroke();
    ctx.globalAlpha = depth; ctx.fillStyle = COL.sensor;
    ctx.beginPath(); ctx.moveTo(x, y - 4); ctx.lineTo(x + 4, y); ctx.lineTo(x, y + 4); ctx.lineTo(x - 4, y); ctx.closePath(); ctx.fill();
    /* an arc just landed: one quiet ring */
    var since = nowS - landedAt;
    if (since >= 0 && since < 1.2) {
      ctx.globalAlpha = (1 - since / 1.2) * 0.6 * depth; ring(x, y, 7 + since * 10); ctx.stroke();
    }
    /* the label, on the side with room, only while the mark faces the reader */
    if (T[2] > 0.2) {
      var name = 'Decoy server', place = sensor.label;
      ctx.font = '600 11px ' + FONT;
      var w1 = ctx.measureText(name).width;
      ctx.font = '11px ' + FONT;
      var w2 = ctx.measureText(place).width, w = Math.max(w1, w2) + 14;
      var left = x + 14 + w > W - 4;
      var bx = left ? x - 14 - w : x + 14, by = y - 17;
      ctx.globalAlpha = Math.min(1, (T[2] - 0.2) * 4);
      ctx.fillStyle = 'rgba(12,12,14,0.78)'; ctx.strokeStyle = LINE; ctx.lineWidth = 1;
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(bx, by, w, 34, 4); else ctx.rect(bx, by, w, 34);
      ctx.fill(); ctx.stroke();
      ctx.textBaseline = 'alphabetic'; ctx.textAlign = 'left';
      ctx.fillStyle = TEXT; ctx.font = '600 11px ' + FONT; ctx.fillText(name, bx + 7, by + 14);
      ctx.fillStyle = TEXT2; ctx.font = '11px ' + FONT; ctx.fillText(place, bx + 7, by + 28);
    }
    ctx.globalAlpha = 1;
  }

  function draw() {
    if (!W || !H) return;
    cx = W / 2; cy = H / 2; R = Math.min(W, H) / 2 * 0.86;
    setView();
    ctx.clearRect(0, 0, W, H);
    /* body: a quiet disc with a soft light from the upper left */
    var g = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R);
    g.addColorStop(0, 'rgba(255,255,255,0.05)'); g.addColorStop(1, 'rgba(255,255,255,0.01)');
    ctx.fillStyle = g; ring(cx, cy, R); ctx.fill();
    ctx.strokeStyle = 'rgba(255,255,255,0.12)'; ctx.lineWidth = 1; ctx.stroke();
    /* graticule */
    ctx.strokeStyle = 'rgba(255,255,255,0.035)'; ctx.lineWidth = 0.7;
    var lng, lat, p, on;
    for (lng = -180; lng < 180; lng += 30) {
      ctx.beginPath(); on = false;
      for (lat = -88; lat <= 88; lat += 4) { p = v3(lat, lng); if (p[2] < 0) { on = false; continue; } if (on) ctx.lineTo(cx + R * p[0], cy - R * p[1]); else { ctx.moveTo(cx + R * p[0], cy - R * p[1]); on = true; } }
      ctx.stroke();
    }
    for (lat = -60; lat <= 60; lat += 30) {
      ctx.beginPath(); on = false;
      for (lng = -180; lng <= 180; lng += 4) { p = v3(lat, lng); if (p[2] < 0) { on = false; continue; } if (on) ctx.lineTo(cx + R * p[0], cy - R * p[1]); else { ctx.moveTo(cx + R * p[0], cy - R * p[1]); on = true; } }
      ctx.stroke();
    }
    /* land: dots bucketed by depth into a few fills, one fillStyle change per bucket */
    if (land) {
      var d = land, sz = Math.max(1.6, R / 170), half = sz / 2, i, b;
      for (i = 0; i < d.n; i++) {
        var cdl = d.cl[i] * cl0 + d.sl[i] * sl0;
        var z = sp0 * d.sp[i] + cp0 * d.cp[i] * cdl;
        if (z <= 0.02) { d.bk[i] = 255; continue; }
        d.bk[i] = Math.min(ALPHA_STEPS - 1, Math.floor(z * ALPHA_STEPS));
        d.px[i] = cx + R * d.cp[i] * (d.sl[i] * cl0 - d.cl[i] * sl0) - half;
        d.py[i] = cy - R * (cp0 * d.sp[i] - sp0 * d.cp[i] * cdl) - half;
      }
      for (b = 0; b < ALPHA_STEPS; b++) {
        ctx.fillStyle = LAND[b];
        for (i = 0; i < d.n; i++) if (d.bk[i] === b) ctx.fillRect(d.px[i], d.py[i], sz, sz);
      }
    }
    var T = sensor ? v3(sensor.lat, sensor.lng) : null;
    /* arcs, under the dots: a lifted great circle from the replayed visitor to the sensor, drawn in, then faded */
    if (T) {
      ctx.lineCap = 'round';
      evs.forEach(function (x) {
        if (x.born === undefined || x.born < 0) return;
        var age = nowS - x.born;
        if (age > 4) return;
        var A = v3(x.spot.lat, x.spot.lng);
        var dot = Math.max(-1, Math.min(1, A[0] * T[0] + A[1] * T[1] + A[2] * T[2]));
        var om = Math.acos(dot);
        if (om < 0.02) return;
        var so = Math.sin(om), lift = 0.16 * Math.min(1, om / 1.4);
        var grow = Math.min(1, age / 1.2), fade = age < 2.2 ? 1 : Math.max(0, 1 - (age - 2.2) / 1.8);
        var steps = 48, pen = false;
        ctx.strokeStyle = COL[x.kind]; ctx.lineWidth = 1.1; ctx.globalAlpha = 0.6 * fade;
        ctx.beginPath();
        for (var k2 = 0; k2 <= steps * grow; k2++) {
          var t = k2 / steps, k1 = Math.sin((1 - t) * om) / so, kk = Math.sin(t * om) / so, sc = 1 + lift * Math.sin(Math.PI * t);
          var X = (A[0] * k1 + T[0] * kk) * sc, Y = (A[1] * k1 + T[1] * kk) * sc, Z = (A[2] * k1 + T[2] * kk) * sc;
          if (Z < 0 && X * X + Y * Y < 1) { pen = false; continue; }
          if (pen) ctx.lineTo(cx + R * X, cy - R * Y); else { ctx.moveTo(cx + R * X, cy - R * Y); pen = true; }
        }
        ctx.stroke();
        ctx.globalAlpha = 1;
      });
    }
    /* dots: one per address, sized by its events; the replayed one brighter with a ping */
    spots.forEach(function (s) {
      var q = v3(s.lat, s.lng);
      if (q[2] < 0) return;
      var px = cx + R * q[0], py = cy - R * q[1], col = COL[s.kind];
      var age = s.born < 0 ? 99 : nowS - s.born;
      var hot = age < 5 ? 1 - age / 5 : 0;
      var depth = 0.5 + 0.5 * q[2];
      var r = radiusOf(s.n);
      ctx.fillStyle = col;
      ctx.globalAlpha = (0.08 + 0.14 * hot) * depth;
      ring(px, py, r + 4 + hot * 3); ctx.fill();
      ctx.globalAlpha = (s.kind === 'conn' ? 0.62 : 0.85) * depth + 0.15 * hot;
      ring(px, py, r + hot); ctx.fill();
      if (s.kind === 'exploit') {
        ctx.strokeStyle = col; ctx.lineWidth = 1.1; ctx.globalAlpha = 0.55 * depth;
        ring(px, py, r + 4); ctx.stroke();
      }
      /* the newest addresses breathe: a slow ring, still under reduced motion */
      if (s.newest) {
        var ph = reduced ? 0.5 : (nowS / 2.4) % 1;
        ctx.strokeStyle = col; ctx.lineWidth = 1;
        ctx.globalAlpha = (reduced ? 0.4 : 0.45 * (1 - ph)) * depth;
        ring(px, py, r + 5 + ph * 8); ctx.stroke();
      }
      if (age < 1.6) {
        var f = age / 1.6;
        ctx.strokeStyle = col; ctx.lineWidth = 1.2; ctx.globalAlpha = (1 - f) * 0.7;
        ring(px, py, r + 2 + f * 18); ctx.stroke();
      }
      ctx.globalAlpha = 1;
    });
    if (T) drawSensor(T);
  }

  /* sharp on HiDPI, sized to its box */
  function size() {
    var b = canvas.getBoundingClientRect(), dpr = Math.min(DPR_CAP, window.devicePixelRatio || 1);
    var nw = Math.max(1, Math.round(b.width)), nh = Math.max(1, Math.round(b.height));
    if (nw === W && nh === H && canvas.width === Math.round(nw * dpr)) return;
    W = nw; H = nh;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }
  if (window.ResizeObserver) new ResizeObserver(size).observe(box);
  else window.addEventListener('resize', size);
  size();

  /* motion */
  var userPaused = false, pagePaused = document.documentElement.classList.contains('is-paused') ||
    document.documentElement.classList.contains('paused');
  var visible = true, raf = 0, last = 0, lastPaint = 0, dragging = false, holdUntil = 0;
  var qi = 0, nextAt = 0, t0 = performance.now();
  function moving() { return !reduced && !userPaused && !pagePaused && visible && !document.hidden; }
  function replayStep(nowMs) {
    if (live || !evs.length || nowMs < nextAt) return;
    var x = evs[qi];
    x.born = x.spot.born = (nowMs - t0) / 1000;
    if (sensor) landedAt = x.born + 1.2;          /* when its arc reaches the sensor */
    fig.dispatchEvent(new CustomEvent('globe:event', { detail: x.e }));
    var nx = evs[qi + 1];
    nextAt = nowMs + (nx ? Math.min(2600, Math.max(320, ((nx.e.ts || 0) - (x.e.ts || 0)) * 1000)) : 3200);
    qi = (qi + 1) % evs.length;
  }
  function frame(now) {
    raf = 0;
    if (!moving()) { last = 0; return; }
    raf = requestAnimationFrame(frame);
    if (now - lastPaint < FRAME_MS) return;          /* frame skip */
    var dt = last ? Math.min(0.1, (now - last) / 1000) : 0; last = now; lastPaint = now;
    if (!dragging && now > holdUntil && spin) { view.lng -= spin * dt; if (view.lng < -180) view.lng += 360; }
    nowS = (now - t0) / 1000;
    replayStep(now);
    draw();
  }
  function kick() { if (!raf && moving()) { last = 0; raf = requestAnimationFrame(frame); } }
  function halt() { if (raf) cancelAnimationFrame(raf); raf = 0; }

  if (window.IntersectionObserver) {
    new IntersectionObserver(function (en) {
      visible = en[en.length - 1].isIntersecting;
      if (visible) kick(); else halt();
    }).observe(box);
  }
  document.addEventListener('visibilitychange', function () { if (document.hidden) halt(); else kick(); });
  function onPage(ev) {
    pagePaused = !!(ev.detail && ev.detail.paused);
    syncButton();
    if (pagePaused) halt(); else kick();
  }
  document.addEventListener('unv:motion', onPage);
  document.addEventListener('unv:pause', onPage);     /* keys.js P and the terminal's Play */

  var btn = fig.querySelector('.globe-pause');
  function syncButton() {
    if (!btn) return;
    var p = userPaused || pagePaused;
    btn.textContent = p ? 'Resume' : 'Pause';
    btn.setAttribute('aria-pressed', String(p));
  }
  if (btn && !reduced && evs.length) {
    btn.hidden = false;
    btn.addEventListener('click', function () {
      if (pagePaused) { pagePaused = false; userPaused = false; }
      else userPaused = !userPaused;
      syncButton();
      if (userPaused) halt(); else kick();
    });
    syncButton();
  }

  /* drag to turn */
  var lx = 0, ly = 0;
  box.addEventListener('pointerdown', function (ev) {
    dragging = true; lx = ev.clientX; ly = ev.clientY; box.classList.add('is-drag');
    try { box.setPointerCapture(ev.pointerId); } catch (e) { /* ignore */ }
  });
  box.addEventListener('pointermove', function (ev) {
    if (!dragging) return;
    var k = 90 / Math.max(120, R);
    view.lng -= (ev.clientX - lx) * k; view.lat = Math.max(-70, Math.min(70, view.lat + (ev.clientY - ly) * k));
    lx = ev.clientX; ly = ev.clientY;
    if (!raf) draw();
  });
  function up() { if (!dragging) return; dragging = false; holdUntil = performance.now() + 2500; box.classList.remove('is-drag'); }
  box.addEventListener('pointerup', up);
  box.addEventListener('pointercancel', up);

  loadLand(opts.land || fig.getAttribute('data-land') || '/static/ds/land-dots.json').then(function (d) {
    land = d;
    draw();
  });

  if (reduced) {
    /* one still frame: every point, nothing moving; announce the newest */
    if (evs.length) fig.dispatchEvent(new CustomEvent('globe:event', { detail: evs[evs.length - 1].e }));
    draw();
  } else kick();

  /* Live: an event that has just been recorded lands now. The replay stops at the first one, and from
     then on the globe shows only what arrives (the recorded points stay as the ground). */
  var live = false, newest = [];
  var byKey = {};
  spots.forEach(function (s) { byKey[s.key] = s; });
  spots.filter(function (s) { return s.newest; }).forEach(function (s) { newest.push(s); });
  function push(e) {
    if (!e || !num(e.lat) || !num(e.lng) || Math.abs(e.lat) > 90 || Math.abs(e.lng) > 180) return false;
    var x = { e: e, kind: KINDS[e.kind] ? e.kind : 'conn', spot: null };
    var key = spotKey(x), s = byKey[key];
    if (!s) {
      if (spots.length >= MAX_SPOTS) return false;
      s = byKey[key] = newSpot(key, x);
      spots.push(s);
    }
    s.n += 1;
    if (KINDS[x.kind] > KINDS[s.kind]) s.kind = x.kind;
    spots.sort(bySeriousness);
    x.spot = s;
    var t = (performance.now() - t0) / 1000;
    if (!raf) nowS = t;
    x.born = s.born = t;
    evs.push(x);
    if (evs.length > MAX_LIVE) evs.splice(0, evs.length - MAX_LIVE);
    live = true;
    if (sensor) landedAt = t + 1.2;
    var at = newest.indexOf(s);
    if (at >= 0) newest.splice(at, 1);
    newest.unshift(s);
    newest.splice(NEWEST).forEach(function (o) { o.newest = false; });
    newest.forEach(function (o) { o.newest = true; });
    fig.dispatchEvent(new CustomEvent('globe:event', { detail: e }));
    if (moving()) kick(); else draw();
    return true;
  }

  return {
    el: box,
    sensor: sensor,
    push: push,
    pause: function () { userPaused = true; syncButton(); halt(); },
    play: function () { userPaused = false; syncButton(); kick(); },
    redraw: draw,
    focus: function (lat, lng) { view.lat = lat; view.lng = lng; draw(); }
  };
}

/* Same-origin paths only: never a URL from captured data. */
function safePath(s) { return typeof s === 'string' && s.charAt(0) === '/' && s.charAt(1) !== '/' && s.charAt(1) !== '\\'; }

function readData(fig) {
  var id = fig.getAttribute('data-events');
  if (id) {
    var node = document.getElementById(id);
    if (node && node.type === 'application/json') {
      try { return Promise.resolve(JSON.parse(node.textContent || '[]')); } catch (e) { return Promise.resolve([]); }
    }
  }
  var src = fig.getAttribute('data-src');
  if (safePath(src)) {
    return fetch(src, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : []; })
      .catch(function () { return []; });
  }
  return Promise.resolve([]);
}

/* Lazy: nothing is fetched or drawn until the globe comes near the screen. */
export function bootGlobes(root) {
  var figs = (root || document).querySelectorAll('[data-globe]');
  Array.prototype.forEach.call(figs, function (fig) {
    if (fig.dataset.globeReady) return;
    fig.dataset.globeReady = '1';
    function start() {
      readData(fig).then(function (data) {
        var api = mountGlobe(fig, data);
        /* a page that feeds live events in (home.js) takes the handle from this event */
        fig.dispatchEvent(new CustomEvent('globe:ready', { detail: api }));
      });
    }
    if (!window.IntersectionObserver) { start(); return; }
    var io = new IntersectionObserver(function (en) {
      if (en.some(function (e) { return e.isIntersecting; })) { io.disconnect(); start(); }
    }, { rootMargin: '300px 0px' });
    io.observe(fig);
  });
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { bootGlobes(document); });
else bootGlobes(document);
