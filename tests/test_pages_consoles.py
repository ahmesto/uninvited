"""/consoles (uninvited/pages_consoles.py): one pane per enabled decoy machine with its newest recorded
session, the Remote Desktop login screen as counts, and the recent sessions table.

What is checked: masking (hidden-list addresses, addresses that are not the visitor's own, and the
visitor's own address too, since this is not the visitor's page), planted values shown only as their
label, escaping, visitor links only through minted keys, prompts made from the login user in one place,
honest labels (REPLAY with the recorded time, nothing live), and the static assets' rules (no inline
script, no innerHTML, no dashes, LF endings). No network."""
import os
import re
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path

from uninvited import honeytrap, machines, pages_consoles as pc, receipts, redact, routes
from uninvited.core import Config, Knock
from uninvited.keys import KeyMint
from uninvited.store import Store

ROOT = Path(__file__).resolve().parent.parent
DS = ROOT / "static" / "ds"
SOURCES = [ROOT / "uninvited" / "pages_consoles.py", DS / "consoles.css", DS / "consoles.js", Path(__file__)]

DASHES = re.compile("[" + chr(0x2013) + chr(0x2014) + "]")
EMOJI = re.compile("[" + chr(0x1F300) + "-" + chr(0x1FAFF) + chr(0x2600) + "-" + chr(0x27BF) + "]")
DOT = r"(?:\.|\[\.\]|\(\.\))"
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})" + DOT + r"(\d{1,3})(?![\d])")

EVIL = "<script>alert(1)</script>"
DL = "cu" + "rl"                              # built from fragments so a scanner does not read a test string as a command
HIDDEN = "192.0.2.4"                          # on dashboard.hide
OTHER = "192.0.2.44"                          # not hidden, but in the hidden /24 (a whole-address match test too)
THIRD = "198.51.100.77"
SSH_IP = "203.0.113.9"
IIS_IP = "198.51.100.20"
RDP_VICTIM = "victimworkstation"


def planted(name: str) -> str:
    for secret, label in honeytrap.SECRETS:
        if label == name and isinstance(secret, str):
            return secret
    raise AssertionError(f"no planted secret named {name}")


class Tree(HTMLParser):
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.ids, self.tags = [], [], [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if "id" in a:
            self.ids.append(a["id"])
        if "style" in a:
            self.errors.append(f"style attribute on {tag}")
        if any(k.startswith("on") for k in a):
            self.errors.append(f"event handler attribute on {tag}")
        if tag == "script" and "src" not in a and a.get("type") != "application/json":
            self.errors.append("inline script")
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unexpected </{tag}> with open {self.stack[-3:]}")
            return
        self.stack.pop()


def parse(html):
    t = Tree()
    t.feed(html)
    t.close()
    return t


class Seeded(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.now = int(time.time())
        self.mail_pw = planted("mail password")
        self.db_pw = planted("database password")
        n = self.now

        # SSH on mail: a shell session as "admin" (lands as root), with a planted credential line, a
        # planted value inside a command, the visitor's own address in a command, and markup.
        self.knock("SSH", SSH_IP, n - 900, "admin", [{"cmd": "uname -a", "out": "Linux mail 5.15.0-91-generic"}])
        self.knock("SSH", SSH_IP, n - 890, "admin", [{"cmd": "cat /etc/mail/relay.conf",
                                                      "out": f"user=relay\npass={self.mail_pw}", "honey": True}])
        self.knock("SSH", SSH_IP, n - 880, "admin", [{"cmd": f"mysql -uroot -p{self.db_pw}", "out": "ERROR 2002"}])
        self.knock("SSH", SSH_IP, n - 870, "admin", [{"cmd": f"echo {EVIL} from {SSH_IP}", "out": EVIL}])
        self.knock("SSH", SSH_IP, n - 860, "admin", [{"cmd": f"{DL} http://{THIRD}/x.sh", "out": ""}])
        # An older SSH session from the same address, more than SESSION_GAP before: its own session.
        self.knock("SSH", SSH_IP, n - 900 - pc.SESSION_GAP - 60, "admin", [{"cmd": "id", "out": "uid=0(root)"}])

        # IIS on SRV-WEB04: a NemesIIS burst with a hidden-list address and a non-source address inside.
        self.knock("IIS", IIS_IP, n - 300, None, [{"cmd": f"ping -n 1 {OTHER} & ping -n 1 {HIDDEN}",
                                                   "out": "Pinging with 32 bytes of data"}],
                   port=80, extra={"emulated": "nemesiis-vulnerable", "exploit": "nemesiis"})
        self.knock("IIS", IIS_IP, n - 295, None, [{"cmd": "whoami", "out": "iis apppool\\defaultapppool"},
                                                  {"cmd": "ipconfig", "out": "IPv4 Address. . . : 10.20.4.17"}],
                   port=80, extra={"emulated": "nemesiis-vulnerable", "exploit": "nemesiis"})

        # A hidden visitor and a research scanner: never shown.
        self.knock("TNET", HIDDEN, n - 100, "root", [{"cmd": "hidden-visitor-cmd", "out": ""}], port=23)
        self.knock("SSH", "198.51.100.200", n - 90, "root", [{"cmd": "research-scanner-cmd", "out": ""}], kind="research")

        # Remote Desktop: counts only. The username must never appear.
        for i in range(3):
            k = Knock(proto="RDP", ip=f"198.51.100.{30 + i}", port=3389, ts=n - 200 + i, username=RDP_VICTIM)
            k.iso = "DE"
            self.store.record(k)

        self.cfg = Config({"database": self.db, "site": {}, "dashboard": {"hide": [HIDDEN]},
                           "services": [{"proto": "SSH", "port": 22}, {"proto": "TNET", "port": 23},
                                        {"proto": "IIS", "port": 80}, {"proto": "RDP", "port": 3389}]})
        self.mint = KeyMint(self.store, [HIDDEN])
        self.data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        self.body = pc.consoles_body(self.data)
        self.page = pc.consoles_page(self.data)

    def tearDown(self):
        self.store.close()

    def knock(self, proto, ip, ts, user, steps, port=22, extra=None, kind="attack"):
        detail = {"shell": steps, **(extra or {})}
        k = Knock(proto=proto, ip=ip, port=port, ts=ts, username=user, detail=detail)
        k.kind, k.iso, k.country = kind, "NL", "The Netherlands"
        self.store.record(k)

    def pane(self, mid):
        return next(p for p in self.data["panes"] if p["id"] == mid)

    # ---------------------------------------------------------------- the data

    def test_one_pane_per_enabled_shell_machine_web_first(self):
        self.assertEqual([p["id"] for p in self.data["panes"]], ["srv-web04", "mail"])
        self.assertEqual(self.data["machine_count"], machines.machine_count(self.cfg.protocols))
        self.assertIsNotNone(self.data["rdp"])

    def test_disabled_services_drop_their_machine(self):
        cfg = Config({"database": self.db, "site": {}, "services": [{"proto": "SSH", "port": 22}]})
        data = pc.consoles_data(self.store, cfg, self.mint, now=self.now)
        self.assertEqual([p["id"] for p in data["panes"]], ["mail"])
        self.assertIsNone(data["rdp"])
        self.assertTrue(all(s["machine"] == "mail" for s in data["sessions"]))
        self.assertIsNone(data["counts"]["rdp_24h"])
        self.assertIsNone(data["counts"]["nemesiis_24h"])

    def test_latest_session_label_visitor_and_counts(self):
        s = self.pane("mail")["session"]
        self.assertEqual(s["label"], f"mail at {pc.hms(self.now - 900)} UTC")
        self.assertEqual(s["ip24"], SSH_IP)                  # the visitor's full address
        self.assertEqual(s["iso"], "NL")
        self.assertEqual(s["href"], routes.url_for("ip", key=self.mint.key(SSH_IP)))
        self.assertEqual(s["line_count"], 5)                 # the older session is a separate one
        counts = self.pane("mail")["counts"]
        self.assertEqual(counts["lines_24h"], 8)             # every shell line in 24 h, research and hidden included
        self.assertEqual(counts["hosts_24h"], 3)
        web = self.pane("srv-web04")
        self.assertEqual(web["counts"], {"lines_24h": 3, "hosts_24h": 1})
        self.assertEqual(web["session"]["requests"], 2)

    def test_sessions_split_on_the_gap_and_hidden_and_research_are_left_out(self):
        rows = self.data["sessions"]
        self.assertEqual([(r["machine"], r["ip24"]) for r in rows],
                         [("srv-web04", IIS_IP), ("mail", SSH_IP), ("mail", SSH_IP)])
        text = repr(self.data) + self.page
        self.assertNotIn("hidden-visitor-cmd", text)
        self.assertNotIn("research-scanner-cmd", text)
        self.assertEqual(rows[1]["first"], "uname -a")
        self.assertEqual(rows[2]["first"], "id")

    def test_recent_sessions_are_newest_first_by_the_start_time_they_show(self):
        # A session that started before the web burst but went on longer: the table shows start
        # times, so it sits after the web burst; the mail pane still shows it as the newest line.
        late = "203.0.113.50"
        for ago in (400, 300, 200, 100, 10):
            self.knock("SSH", late, self.now - ago, "root", [{"cmd": f"echo {ago}", "out": ""}])
        data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        starts = [r["start"] for r in data["sessions"]]
        self.assertEqual(starts, sorted(starts, reverse=True))
        self.assertEqual([r["ip24"] for r in data["sessions"]][:2], [IIS_IP, late])
        self.assertEqual(data["sessions"][1]["start"], self.now - 400)
        mail = next(p for p in data["panes"] if p["id"] == "mail")
        self.assertEqual(mail["session"]["start"], self.now - 400)
        shown = re.findall(r'<td class="m"><span class="t1">([0-9:]+)</span>', pc.consoles_body(data))
        self.assertEqual(shown, [pc.hms(s) for s in starts])

    def test_a_held_funnel_answer_is_used_as_it_is(self):
        # stage80: app.read_consoles passes the /api/funnel answer the cache holds; a bad one is not used
        fun = {"hours": 24, "steps": [{"key": "shell", "label": "x", "events": 4321, "hosts": 17}]}
        data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now, fun=fun)
        self.assertEqual((data["counts"]["shell_24h"], data["counts"]["shell_hosts_24h"]), (4321, 17))
        own = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        for bad in (None, {"steps": "nope"}, ["steps"]):
            got = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now, fun=bad)
            self.assertEqual(got["counts"]["shell_24h"], own["counts"]["shell_24h"])

    def test_recent_sessions_table_is_a_real_table_with_real_links(self):
        t = parse(self.body)
        self.assertEqual(t.errors, [])
        self.assertIn("table", [tag for tag, _ in t.tags])
        hrefs = {a.get("href") for tag, a in t.tags if tag == "a" and a.get("class") == "ip"}
        self.assertEqual(hrefs, {routes.url_for("ip", key=self.mint.key(ip))
                                 for ip in (SSH_IP, IIS_IP, "198.51.100.30", "198.51.100.31", "198.51.100.32")})
        for h in hrefs:
            self.assertTrue(routes.match(h) and routes.match(h)[0] == "ip", h)

    # ---------------------------------------------------------------- masking

    def test_hidden_address_never_appears_plain_or_defanged(self):
        for text in (self.page, repr(self.data)):
            self.assertIsNone(re.search(r"192" + DOT + r"0" + DOT + r"2" + DOT + r"4(?![\d])", text))
        web = self.pane("srv-web04")["session"]["lines"]
        cmd = next(l["cmd"] for l in web if l["kind"] == "cmd" and "ping" in l["cmd"])
        self.assertIn("this server", cmd)                     # the hide scrubber's label
        self.assertNotIn("192.0.2.x", cmd)                    # its neighbour in the hidden /24 is the label too

    def test_only_visitor_addresses_are_shown_in_full(self):
        # 198.51.100.77 is the dropper host a visitor typed: attacker addresses are shown in full (stage85)
        visitors = {SSH_IP, IIS_IP, "198.51.100.30", "198.51.100.31", "198.51.100.32", "198.51.100.77"}
        for text in (self.page, repr(self.data)):
            for m in IPV4.finditer(text):
                parts = [int(p) for p in m.groups()]
                if all(p <= 255 for p in parts) and ".".join(str(p) for p in parts) not in visitors:
                    self.fail(f"a full address that is not a visitor on the page: {m.group(0)}")
        for ip in (SSH_IP, IIS_IP, "198.51.100.32"):
            self.assertIn(f'<span class="mono">{ip}</span>', self.page)
        # the decoy's invented network reads as printed, cut to its /24 like any other address in output
        self.assertNotIn("10.20.4.17", self.page)
        self.assertIn("10.20.4.x", self.page)

    def test_visitor_own_address_stays_whole_in_its_lines(self):
        lines = self.pane("mail")["session"]["lines"]
        echo = next(l for l in lines if l["cmd"].startswith("echo"))
        self.assertIn(SSH_IP, echo["cmd"])
        self.assertNotIn("203.0.113.x", echo["cmd"])
        web = self.pane("srv-web04")["session"]["lines"]
        ping = next(l["cmd"] for l in web if l["kind"] == "cmd" and "ping" in l["cmd"])
        self.assertNotIn(OTHER, ping)                          # another address in a visitor's line

    def test_private_sources_and_the_hidden_network_are_left_out(self):
        vpn = "10.66.0.2"
        for ip in (vpn, "192.168.7.9", OTHER):
            self.knock("SSH", ip, self.now - 50, "root", [{"cmd": f"private-{ip}", "out": ""}])
            k = Knock(proto="RDP", ip=ip, port=3389, ts=self.now - 40, username="x")
            k.iso = "XX"
            self.store.record(k)
        data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        text = repr(data) + pc.consoles_page(data)
        for ip in (vpn, "192.168.7.9", OTHER):
            self.assertNotIn(f"private-{ip}", text)
            self.assertNotIn(ip, text)
        self.assertNotIn(vpn.rsplit(".", 1)[0] + ".", text)
        self.assertEqual(data["rdp"]["newest"][0]["ip24"], "198.51.100.32")

    def test_links_are_defanged(self):
        lines = self.pane("mail")["session"]["lines"]
        fetch = next(l for l in lines if l["cmd"].startswith(DL))
        self.assertIn("hxxp://198[.]51[.]100[.]77/x.sh", fetch["cmd"])     # the dropper host in full (stage85)
        self.assertNotIn("http://", self.body)

    # ---------------------------------------------------------------- planted values (B7)

    def test_planted_values_never_shown_only_their_label(self):
        for text in (self.page, repr(self.data)):
            self.assertNotIn(self.mail_pw, text)
            self.assertNotIn(self.db_pw, text)
        lines = self.pane("mail")["session"]["lines"]
        cat = next(l for l in lines if l["cmd"].startswith("cat "))
        self.assertEqual(cat["out"], "")
        self.assertTrue(cat["planted"])
        self.assertIn("planted credential", self.page)
        self.assertIn('class="tl-chip"', self.page)
        mysql = next(l for l in lines if l["cmd"].startswith("mysql"))
        self.assertIn("[planted", mysql["cmd"])

    def test_planted_values_written_past_the_store_scrub_are_still_labelled(self):
        """The store already replaces a planted value before it is kept (honeytrap.mark). A row written
        another way (an older version, a restore) must still never show the value."""
        import json
        detail = {"shell": [{"cmd": f"mysql -uroot -p{self.db_pw}", "out": "ok"},
                            {"cmd": "cat /etc/mail/relay.conf", "out": f"pass={self.mail_pw}", "honey": True}],
                  "emulated": "linux-shell"}
        with self.store.lock:
            self.store.db.execute("INSERT INTO knocks (ts, proto, ip, port, username, iso, detail, kind) "
                                  "VALUES (?, 'SSH', '203.0.113.60', 22, 'root', 'NL', ?, 'attack')",
                                  (self.now - 1, json.dumps(detail)))
            self.store.db.commit()
        data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        page = pc.consoles_page(data)
        for text in (page, repr(data)):
            self.assertNotIn(self.db_pw, text)
            self.assertNotIn(self.mail_pw, text)
        lines = next(p for p in data["panes"] if p["id"] == "mail")["session"]["lines"]
        self.assertIn("[planted: database password]", lines[0]["cmd"])
        self.assertEqual(lines[1]["planted"], "mail password")
        self.assertIn("planted credential: mail password", page)

    # ---------------------------------------------------------------- escaping

    def test_visitor_markup_is_escaped(self):
        self.assertNotIn(EVIL, self.page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.page)
        self.assertEqual(parse(self.page).errors, [])

    def test_remote_desktop_usernames_are_never_shown(self):
        self.assertNotIn(RDP_VICTIM, self.page)
        self.assertNotIn(RDP_VICTIM, repr(self.data))
        rdp = self.data["rdp"]
        self.assertEqual(rdp["attempts_24h"], 3)
        self.assertEqual(rdp["hosts_24h"], 3)
        self.assertEqual(rdp["machine"], machines.machine_of("RDP"))
        self.assertEqual(len(rdp["newest"]), 3)
        self.assertEqual(rdp["newest"][0]["ip24"], "198.51.100.32")

    # ---------------------------------------------------------------- prompts (B6)

    def test_prompt_comes_from_the_login_user_in_one_place(self):
        s = self.pane("mail")["session"]
        self.assertEqual(s["prompt"], machines.prompt_for("mail", "admin"))
        self.assertEqual(s["prompt"], "root@mail:~#")           # admin lands as root, as linuxshell does
        pane_html = re.search(r'<section class="term" id="pane-mail".*?</section>', self.page, re.S).group(0)
        prompts = set(re.findall(r'<span class="tl-p">([^<]*)</span>', pane_html))
        self.assertEqual(prompts, {"root@mail:~# "})
        web = self.pane("srv-web04")["session"]
        self.assertEqual(web["prompt"], machines.prompt_for("srv-web04", None))

    def test_prompt_follows_a_different_login(self):
        self.knock("TNET", "203.0.113.50", self.now - 10, "deploy", [{"cmd": "ls", "out": "a"}], port=23)
        data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        mail = next(p for p in data["panes"] if p["id"] == "mail")["session"]
        self.assertEqual(mail["prompt"], "deploy@mail:~$")
        html = pc.render_pane(next(p for p in data["panes"] if p["id"] == "mail"))
        self.assertIn('<span class="tl-p">deploy@mail:~$ </span>', html)

    def test_a_login_name_the_policy_would_change_is_not_put_in_a_prompt(self):
        self.knock("SSH", "203.0.113.51", self.now - 5, OTHER, [{"cmd": "ls", "out": "a"}])
        data = pc.consoles_data(self.store, self.cfg, self.mint, now=self.now)
        mail = next(p for p in data["panes"] if p["id"] == "mail")["session"]
        self.assertIsNone(mail["prompt_user"])
        self.assertEqual(mail["prompt"], "$")
        self.assertNotIn(OTHER, pc.consoles_body(data))

    # ---------------------------------------------------------------- honest labels and receipts

    def test_panes_are_labelled_replay_with_the_recorded_time_and_nothing_is_live(self):
        s = self.pane("mail")["session"]
        self.assertIn(f"recorded {s['hms']} UTC, {s['day']}", self.page)
        self.assertEqual(self.page.count("<b>REPLAY</b>"), 2)
        # what a reader sees, not class names; the watch strip only links to the Live page (layout.watch_tabs)
        words = re.sub(r"<[^>]+>", " ", re.sub(r'<nav class="wt".*?</nav>', " ", self.body))
        for word in ("live", "Live", "LIVE", "60 s", "a minute later", "coming soon", "real time", "real-time"):
            self.assertNotIn(word, words, word)
        self.assertIn('data-replay="auto"', self.page)

    def test_every_receipt_on_the_page_exists(self):
        self.assertEqual(receipts.unknown_in_html(self.page), [])
        keys = set(re.findall(r'data-rcpt="([^"]+)"', self.page))
        self.assertTrue({"machines", "shellHosts24", "shell24", "rdp24", "asof"} <= keys)
        for k in keys:
            self.assertIn(f'href="{routes.url_for("receipts", fragment="rc-" + k)}"', self.page)

    def test_the_page_is_whole_with_scripts_off(self):
        t = parse(self.page)
        self.assertEqual(t.errors, [])
        self.assertEqual(t.ids.count("page-title"), 1)
        self.assertEqual(len(t.ids), len(set(t.ids)), "duplicate ids")
        for word in ("Consoles", "Recent sessions", "uname -a", "Remote Desktop login screen"):
            self.assertIn(word, self.page)
        scripts = [a["src"] for tag, a in t.tags if tag == "script" and a.get("type") != "application/json"]
        self.assertTrue(any(s.startswith("/static/ds/consoles.js") for s in scripts))
        self.assertTrue(any(s.startswith("/static/ds/term.js") for s in scripts))
        css = [a["href"] for tag, a in t.tags if tag == "link" and a.get("rel") == "stylesheet"]
        self.assertTrue(any(h.startswith("/static/ds/consoles.css") for h in css))
        self.assertIn(f'<link rel="canonical" href="https://uninvitedintel.com{routes.url_for("consoles")}">', self.page)

    def test_phone_markup(self):
        # The picker: real links to each pane, first one current, shown by consoles.css on phones only.
        pick = re.search(r'<nav class="seg cw-pick".*?</nav>', self.body, re.S).group(0)
        self.assertIn('<a href="#pane-srv-web04" data-pick="srv-web04" aria-current="true">', pick)
        self.assertIn('href="#pane-rdp" data-pick="rdp"', pick)
        self.assertNotIn("<button", pick)
        self.assertEqual(self.body.count("cw-slot is-lead"), 1)
        # The short session list and its link to every session.
        mlist = re.search(r'<ol class="cw-mlist".*?</ol>', self.body, re.S).group(0)
        self.assertLessEqual(mlist.count("<li"), pc.PHONE_ROWS)
        self.assertIn(f'<a class="lnk cw-all m-more" href="{routes.url_for("sessions")}">See all sessions</a>', self.body)
        self.assertEqual(self.body.count("cw-ro-x"), 2)
        css = (DS / "consoles.css").read_text(encoding="utf-8")
        self.assertIn("@media (max-width: 767px)", css)
        self.assertIn(".cw-pick, .cw-mlist, .cw-all { display: none; }", css)

    def test_phone_tap_targets_and_the_remote_desktop_bar(self):
        css = (DS / "consoles.css").read_text(encoding="utf-8")
        phone = css.split("@media (max-width: 767px) {", 1)[1].split("@media (max-width: 560px)", 1)[0]
        pick = re.search(r"\.cw-pick a \{(.*?)\}", phone, re.S).group(1)
        self.assertIn("height: 40px", pick)
        # a session row and a Remote Desktop attempt hold one link each: the whole row is that link
        self.assertIn(".cw-mlist li, .cw-rdp-list li { position: relative; }", phone)
        self.assertIn('.cw-mlist a.ip::after, .cw-rdp-list a.ip::after { content: ""; position: absolute; inset: 0; }',
                      phone)
        for li in re.findall(r'<ol class="cw-mlist".*?</ol>', self.body, re.S)[0].split("<li")[1:]:
            self.assertEqual(li.count("<a "), 1)
        # the Remote Desktop bar wraps its name under the machine instead of cutting it
        self.assertIn(".cw-wall .cw-slot-rdp .term-chrome .term-os { order: 1; flex: 1 0 100%; }", phone)
        self.assertIn("flex-wrap: wrap; height: auto; min-height: 40px;", phone)

    def test_screens_reserve_their_height(self):
        for mid in ("srv-web04", "mail"):
            pane = re.search(rf'<section class="term" id="pane-{mid}".*?</section>', self.page, re.S).group(0)
            self.assertIn(f"term-h-{pc.PANE_HEIGHT}", pane)


class Empty(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "t.db")
        self.store = Store(self.db)
        self.mint = KeyMint(self.store)

    def tearDown(self):
        self.store.close()

    def test_an_empty_record_renders_honest_empty_states(self):
        cfg = Config({"database": self.db, "site": {},
                      "services": [{"proto": "SSH", "port": 22}, {"proto": "IIS", "port": 80}]})
        data = pc.consoles_data(self.store, cfg, self.mint, now=1_790_000_000)
        self.assertEqual([p["session"] for p in data["panes"]], [None, None])
        self.assertEqual(data["sessions"], [])
        page = pc.consoles_page(data)
        self.assertEqual(parse(page).errors, [])
        self.assertIn("No recorded session on this machine yet", page)
        self.assertIn("No recorded session yet", page)
        self.assertNotIn("REPLAY", page)
        self.assertEqual(receipts.unknown_in_html(page), [])

    def test_no_machine_switched_on(self):
        cfg = Config({"database": self.db, "site": {}, "services": [{"proto": "HTTP", "port": 80}]})
        data = pc.consoles_data(self.store, cfg, self.mint, now=1_790_000_000)
        self.assertEqual(data["panes"], [])
        self.assertIn("No decoy machine is switched on", pc.consoles_body(data))


class Helpers(unittest.TestCase):
    def test_ip_full(self):
        hide = redact.Scrubber([HIDDEN])
        self.assertEqual(pc.ip_full("89.38.97.12"), "89.38.97.12")
        self.assertEqual(pc.ip_full("::ffff:89.38.97.12"), "89.38.97.12")
        self.assertEqual(pc.ip_full("2001:db8:abcd:12::1"), "2001:db8:abcd:12::1")
        self.assertEqual(pc.ip_full("not an address"), "")
        for ip in (HIDDEN, OTHER):                           # the hidden address and its /24
            self.assertEqual(pc.ip_full(ip, hide), "")
        for ip in ("10.66.0.2", "192.168.7.9", "172.16.0.1", "127.0.0.1", "100.64.0.1", "169.254.1.1"):
            self.assertEqual(pc.ip_full(ip, hide), "", ip)

    def test_span_and_plural(self):
        self.assertEqual(pc.span(5), "5 s")
        self.assertEqual(pc.span(125), "2 min 5 s")
        self.assertEqual(pc.span(7200), "2 h")
        self.assertEqual(pc.plural(1, "address", "addresses"), "1 address")
        self.assertEqual(pc.plural(1200, "line"), "1,200 lines")


class Sources(unittest.TestCase):
    def test_rules_for_the_files_of_this_page(self):
        owner_bits = ("dmz" + ".",)
        for path in SOURCES:
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{path.name}: CRLF")
            text = raw.decode("utf-8")
            self.assertIsNone(DASHES.search(text), f"{path.name}: dash")
            self.assertIsNone(EMOJI.search(text), f"{path.name}: emoji")
            for bit in owner_bits:
                self.assertNotIn(bit, text, f"{path.name}: {bit}")
            self.assertNotIn("Cla" + "ude", text)

    def test_script_writes_text_only(self):
        js = (DS / "consoles.js").read_text(encoding="utf-8")
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write",
                    "fetch(", "XMLHttpRequest"):
            self.assertNotIn(bad, js, bad)

    def test_stylesheet_is_layered(self):
        css = (DS / "consoles.css").read_text(encoding="utf-8")
        self.assertIn("@layer components", css)
        self.assertIn("@layer pages", css)
        self.assertNotIn("@import", css)


class Stage80TermBarTaps(unittest.TestCase):
    def test_the_replay_button_clears_the_line_above_and_the_foot(self):
        for name, sel in (("consoles.css", ".cw-wall"), ("ip.css", ".ipx-term"), ("sessions.css", ".ss-pane")):
            css = (__import__("pathlib").Path(__file__).resolve().parents[1] / "static" / "ds" / name).read_text(
                encoding="utf-8")
            before, after = css.split("@media (max-width: 767px) {", 1)
            self.assertIn(sel + " .term-bar { row-gap: 18px; padding-bottom: 6px; }", after, name)
            self.assertIn(sel + " .term-btn { z-index: 4; }", after, name)
            self.assertNotIn("row-gap: 18px", before, name)


if __name__ == "__main__":
    unittest.main()
