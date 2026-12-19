/* Uninvited Intel: intel.js. An enhancement for the Intel tables (uninvited/intel_kit.py table()).

   A table marked data-ik-sort has headers marked data-sort="num" or "text". Each such header gets
   a button; pressing it sorts the rows by that column, then again in the other direction, and the
   header carries aria-sort. Numbers are read from the cell's text with the separators dropped.
   Rows are moved, never rebuilt: no markup is written, only existing nodes are reordered.
   Without this script the table is whole, in the order the server chose. */
(function () {
  'use strict';

  function key(td, kind) {
    var t = td ? (td.textContent || '').trim() : '';
    if (kind === 'num') {
      var n = parseFloat(t.replace(/[^0-9.\-]/g, ''));
      return isNaN(n) ? -Infinity : n;
    }
    return t.toLowerCase();
  }

  function sortBy(table, th, idx, kind) {
    var dir = th.getAttribute('aria-sort') === 'descending' ? 'ascending'
      : th.getAttribute('aria-sort') === 'ascending' ? 'descending'
      : (kind === 'num' ? 'descending' : 'ascending');
    Array.prototype.forEach.call(table.tHead.rows[0].cells, function (c) { c.removeAttribute('aria-sort'); });
    th.setAttribute('aria-sort', dir);
    var body = table.tBodies[0];
    var rows = Array.prototype.slice.call(body.rows).map(function (tr, i) {
      return { tr: tr, i: i, k: key(tr.cells[idx], kind) };
    });
    var sign = dir === 'ascending' ? 1 : -1;
    rows.sort(function (a, b) {
      if (a.k < b.k) return -sign;
      if (a.k > b.k) return sign;
      return a.i - b.i;
    });
    rows.forEach(function (r) { body.appendChild(r.tr); });
  }

  function enhance(table) {
    if (!table.tHead || !table.tBodies[0] || table.tBodies[0].rows.length < 2) return;
    Array.prototype.forEach.call(table.tHead.rows[0].cells, function (th, idx) {
      var kind = th.getAttribute('data-sort');
      if (kind !== 'num' && kind !== 'text') return;
      var btn = document.createElement('button');
      btn.type = 'button';
      while (th.firstChild) btn.appendChild(th.firstChild);
      th.appendChild(btn);
      btn.addEventListener('click', function () { sortBy(table, th, idx, kind); });
    });
  }

  function init() {
    Array.prototype.forEach.call(document.querySelectorAll('table[data-ik-sort]'), enhance);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
