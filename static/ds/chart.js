/* Uninvited Intel: chart.js. A readout over the server-rendered traffic line.

   The line itself is drawn on the server (uninvited/chartsvg.py, area_svg) and
   is complete without this file. This module adds, to every
   [data-chart="area"] block:
     - a dashed hover rule and dot that follow the pointer;
     - a readout with the bucket's time range, its count and, when the page
       sent them, the count from research scanners;
     - the same readout from the keyboard: the chart takes focus, Left and
       Right move one bucket, Home and End jump, Esc hides it.
   Text goes in through textContent only; positions go through the CSSOM. */

var SVGNS = 'http://www.w3.org/2000/svg';

function nums(s) {
  if (!s) return [];
  return s.split(',').map(function (v) { var n = parseInt(v, 10); return isFinite(n) ? n : 0; });
}
function fmt(n) { return Number(n).toLocaleString('en-US'); }
function hm(ts) {
  var d = new Date(ts * 1000);
  return String(d.getUTCHours()).padStart(2, '0') + ':' + String(d.getUTCMinutes()).padStart(2, '0');
}
function el(tag, cls, text) {
  var e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function sv(tag, attrs) {
  var e = document.createElementNS(SVGNS, tag);
  Object.keys(attrs).forEach(function (k) { e.setAttribute(k, attrs[k]); });
  return e;
}

export function enhanceArea(box) {
  if (!box || box.dataset.enhanced) return null;
  var svg = box.querySelector('svg.ch-svg');
  var values = nums(box.dataset.values);
  var n = values.length;
  if (!svg || !n) return null;
  box.dataset.enhanced = '1';
  var research = box.dataset.research ? nums(box.dataset.research) : null;
  var start = parseInt(box.dataset.start, 10) || 0;
  var step = parseInt(box.dataset.step, 10) || 600;
  var label = (box.dataset.label || 'Events').toLowerCase();
  var padT = parseFloat(box.dataset.padTop) || 18;
  var padB = parseFloat(box.dataset.padBottom) || 2;
  var max = Math.max.apply(null, values.concat([1]));

  var rule = sv('line', { class: 'ch-hover', x1: '0', x2: '0', y1: String(padT - 6), y2: '100%', visibility: 'hidden' });
  var dot = sv('circle', { class: 'ch-hover-dot', cx: '0', cy: '0', r: '3', fill: 'currentColor', visibility: 'hidden' });
  svg.appendChild(rule);
  svg.appendChild(dot);

  var tip = el('div', 'ch-tip');
  tip.hidden = true;
  tip.setAttribute('aria-hidden', 'true');
  var tipWhen = el('div', 'dim');
  var tipLine = el('div');
  tip.appendChild(tipWhen);
  tip.appendChild(tipLine);
  box.appendChild(tip);

  /* A polite status line for keyboard readers; the visual tip is aria-hidden. */
  var live = el('div', 'sr-only');
  live.setAttribute('role', 'status');
  box.appendChild(live);

  svg.setAttribute('tabindex', '0');
  svg.setAttribute('aria-keyshortcuts', 'ArrowLeft ArrowRight Home End');

  var cur = -1;
  function show(i, fromKey) {
    cur = i;
    var b = svg.getBoundingClientRect();
    var h = b.height;
    var pct = n < 2 ? 0 : (i / (n - 1)) * 100;
    var y = padT + (h - padT - padB) * (1 - values[i] / max);
    rule.setAttribute('x1', pct + '%');
    rule.setAttribute('x2', pct + '%');
    dot.setAttribute('cx', pct + '%');
    dot.setAttribute('cy', String(y));
    rule.setAttribute('visibility', 'visible');
    dot.setAttribute('visibility', 'visible');

    var when = hm(start + i * step) + ' to ' + hm(start + (i + 1) * step) + ' UTC';
    tipWhen.textContent = when;
    tipLine.textContent = '';
    var bold = el('b', null, fmt(values[i]));
    tipLine.appendChild(bold);
    tipLine.appendChild(document.createTextNode(' ' + label));
    var extra = '';
    if (research && research[i]) {
      extra = ', ' + fmt(research[i]) + ' from research scanners';
      tipLine.appendChild(el('span', 'dim', extra));
    }
    tip.hidden = false;

    /* place the tip inside the chart box, beside the rule, kept inside the box */
    var bw = box.clientWidth;
    var x = (pct / 100) * b.width + (b.left - box.getBoundingClientRect().left);
    var tw = tip.offsetWidth;
    var left = x + 12;
    if (left + tw > bw) left = x - tw - 12;
    if (left < 0) left = 0;
    tip.style.setProperty('left', Math.round(left) + 'px');
    tip.style.setProperty('top', Math.max(0, Math.round(y - tip.offsetHeight - 10)) + 'px');

    if (fromKey) live.textContent = when + ': ' + fmt(values[i]) + ' ' + label + extra + '.';
  }
  function hide() {
    cur = -1;
    tip.hidden = true;
    rule.setAttribute('visibility', 'hidden');
    dot.setAttribute('visibility', 'hidden');
  }
  function at(ev) {
    var b = svg.getBoundingClientRect();
    if (!b.width) return 0;
    return Math.max(0, Math.min(n - 1, Math.round((ev.clientX - b.left) / b.width * (n - 1))));
  }
  svg.addEventListener('pointermove', function (ev) { show(at(ev), false); });
  svg.addEventListener('pointerleave', hide);
  svg.addEventListener('blur', hide);
  svg.addEventListener('keydown', function (ev) {
    var i = cur;
    if (ev.key === 'ArrowRight') i = cur < 0 ? n - 1 : Math.min(n - 1, cur + 1);
    else if (ev.key === 'ArrowLeft') i = cur < 0 ? n - 1 : Math.max(0, cur - 1);
    else if (ev.key === 'Home') i = 0;
    else if (ev.key === 'End') i = n - 1;
    else if (ev.key === 'Escape' && cur > -1) { hide(); ev.preventDefault(); return; }
    else return;
    ev.preventDefault();
    show(i, true);
  });
  /* the box width changed: keep the rule and tip where they belong */
  if (window.ResizeObserver) new ResizeObserver(function () { if (cur > -1) show(cur, false); }).observe(box);
  return { el: box, show: show, hide: hide };
}

export function enhanceAll(root) {
  var list = (root || document).querySelectorAll('[data-chart="area"]');
  var out = [];
  for (var i = 0; i < list.length; i++) { var r = enhanceArea(list[i]); if (r) out.push(r); }
  return out;
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { enhanceAll(document); });
else enhanceAll(document);
