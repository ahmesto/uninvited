/* Uninvited Intel: ip.js. Enhances /ip/{key}, which the server renders whole
   (uninvited/pages_ip.py). Load after term.js, which replays the session pane.
   Nothing here is needed to read the page. With it:
     - Copy address and Copy link buttons appear in the page head;
     - the wrong-entry form appears and is sent to POST /api/report as JSON, the same
       request the dashboard's evidence drawer sends. Without it, the page explains
       how to send that request by hand.
   The address is read from the page body (#ipx-addr), never from the URL, which
   carries only the key. Words go in through textContent only. */
(function () {
  'use strict';

  function addr() {
    var el = document.getElementById('ipx-addr');
    return el ? (el.textContent || '').trim() : '';
  }

  function flash(btn, text) {
    var was = btn.textContent;
    btn.textContent = text;
    setTimeout(function () { btn.textContent = was; }, 1400);
  }

  function copy(text, btn) {
    if (!text || !navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () { flash(btn, 'Copied'); }, function () { /* ignore */ });
  }

  function tools() {
    var box = document.querySelector('.ipx-tools');
    if (!box || !navigator.clipboard) return;
    box.hidden = false;
    box.addEventListener('click', function (ev) {
      var btn = ev.target.closest('button[data-copy]');
      if (!btn) return;
      var what = btn.getAttribute('data-copy');
      copy(what === 'address' ? addr() : location.href.split('#')[0], btn);
    });
  }

  function report() {
    var form = document.getElementById('ipx-report');
    if (!form || !window.fetch) return;
    var note = form.querySelector('textarea');
    var msg = form.querySelector('.ipx-msg');
    var send = form.querySelector('button[type="submit"]');
    form.hidden = false;
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var ip = addr();
      if (!ip) return;
      msg.className = 'ipx-msg';
      msg.textContent = 'Sending';
      send.disabled = true;
      fetch('/api/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: ip, note: (note.value || '').slice(0, 500) })
      }).then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (d) { return { ok: r.ok, d: d }; });
      }).then(function (res) {
        send.disabled = false;
        if (res.ok) {
          note.value = '';
          msg.textContent = (res.d && typeof res.d.message === 'string') ? res.d.message : 'Thanks. It will be looked at.';
          return;
        }
        msg.className = 'ipx-msg is-err';
        msg.textContent = (res.d && typeof res.d.error === 'string') ? res.d.error : 'That did not go through.';
      }).catch(function () {
        send.disabled = false;
        msg.className = 'ipx-msg is-err';
        msg.textContent = 'Could not reach the server.';
      });
    });
  }

  function boot() {
    tools();
    report();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
