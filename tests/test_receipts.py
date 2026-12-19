"""The receipts registry (audit M26): one definition per published number, true of the code."""
import html.parser
import inspect
import json
import os
import re
import unittest

from uninvited import receipts

# Every receipt key the direction F prototype uses (data-rcpt, rcpt: and ui.num keys in f-hybrid/assets),
# as of the pre-build audit. Each must resolve to a registry key, directly or through MERGED.
PROTOTYPE_KEYS = (
    "asof", "attack24", "campEvents", "campaigns", "confidence", "credShape", "credstats", "droppers",
    "emerging", "emerging7", "events24", "exploit24", "feedLists", "globe", "heat7", "hosts24", "hostsAll",
    "intents", "kpm", "listeners24", "mix24", "narrative", "nemesiis", "nemesiis24", "nemesiisHourly",
    "offender", "offenders", "portmark", "rdp24", "rebuild", "research", "services24", "session", "shell24",
    "shellHosts24", "signs", "split", "spotHourly", "timeline", "total", "tries", "week7",
)

PROTOTYPE_ASSETS = os.path.join(os.path.dirname(__file__), "..", "..", "uninvited-design", "f-hybrid", "assets")

FORBIDDEN = ("planned", "coming soon", "roadmap", "phase", "every few seconds", "60 s behind",
             "a minute later", "real time", "real-time")


def texts():
    for r in receipts.all():
        for field in ("key", "title", "definition", "window", "source", "limit", "unit"):
            yield r["key"], field, r[field]


class RegistryShapeTests(unittest.TestCase):
    def test_keys_are_unique_and_well_formed(self):
        ks = receipts.keys()
        self.assertEqual(len(ks), len(set(ks)))
        for k in ks:
            self.assertRegex(k, receipts.KEY.pattern)

    def test_every_field_is_present(self):
        for r in receipts.all():
            for field in ("key", "title", "definition", "window", "source", "limit", "unit", "href"):
                self.assertTrue(str(r.get(field) or "").strip(), f"{r['key']} has no {field}")
            self.assertIn(r["unit"], receipts.UNITS, r["key"])

    def test_text_is_plain_ascii_without_dashes(self):
        for key, field, value in texts():
            self.assertNotIn("\u2014", value, f"{key}.{field}")
            self.assertNotIn("\u2013", value, f"{key}.{field}")
            self.assertTrue(value.isascii(), f"{key}.{field} is not plain ASCII")
            self.assertNotIn("{", value, f"{key}.{field} has an unfilled placeholder")

    def test_no_overpromising_or_unbacked_timing(self):
        for key, field, value in texts():
            low = value.lower()
            for word in FORBIDDEN:
                self.assertNotIn(word, low, f"{key}.{field} says {word!r}")

    def test_connections_is_not_a_unit(self):
        # The audit's conflict: one per-service count was called events in one place and connections in another.
        for r in receipts.all():
            self.assertNotIn("connection", r["title"].lower(), r["key"])
            self.assertNotIn("connection", r["unit"], r["key"])
        self.assertEqual(receipts.get("services24")["unit"], "events")

    def test_source_names_a_route_or_table(self):
        for r in receipts.all():
            self.assertTrue(re.search(r"/api/|/feed/|table|\.py|page build", r["source"]), r["key"])


class MergeTests(unittest.TestCase):
    def test_every_prototype_key_resolves(self):
        for k in PROTOTYPE_KEYS:
            self.assertIsNotNone(receipts.canonical(k), k)
            self.assertIsNotNone(receipts.get(k), k)

    def test_merged_keys_point_at_registry_keys_and_are_not_keys_themselves(self):
        for old, new in receipts.MERGED.items():
            self.assertIn(new, receipts.keys(), old)
            self.assertNotIn(old, receipts.keys(), old)
            self.assertEqual(receipts.get(old)["key"], new)

    def test_the_conflicts_the_audit_names_are_merged(self):
        self.assertEqual(receipts.canonical("mix24"), receipts.canonical("listeners24"))
        self.assertEqual(receipts.canonical("tries"), "credstats")
        self.assertEqual(receipts.canonical("emerging7"), "emerging")
        self.assertEqual(receipts.canonical("spotHourly"), "nemesiisHourly")

    def test_unknown_keys(self):
        self.assertIsNone(receipts.get("nope"))
        self.assertIsNone(receipts.canonical(""))

    @unittest.skipUnless(os.path.isdir(PROTOTYPE_ASSETS), "prototype not beside the repo")
    def test_prototype_usage_matches_the_list_above(self):
        used = set()
        pats = (r"rcpt\s*:\s*'([A-Za-z0-9_]+)'", r"\brcpt\([^;]*?,\s*'([A-Za-z0-9_]+)'\)",
                r"\bnum\([^;]*?\),\s*'([A-Za-z0-9_]+)'", r"\bnum\('[^']*',\s*'([A-Za-z0-9_]+)'",
                r'data-rcpt="([A-Za-z0-9_]+)"')
        for name in os.listdir(PROTOTYPE_ASSETS):
            if name.endswith(".js"):
                with open(os.path.join(PROTOTYPE_ASSETS, name), encoding="utf-8") as fh:
                    src = fh.read()
                for p in pats:
                    used.update(re.findall(p, src))
        for k in used:
            self.assertIsNotNone(receipts.canonical(k), f"prototype key {k} has no receipt")


class FactsMatchTheCodeTests(unittest.TestCase):
    """Every number a receipt quotes is the constant the code uses."""

    def default(self, fn, name):
        return inspect.signature(fn).parameters[name].default

    def test_facts(self):
        from uninvited import analyze, app, campaigns, core, feeds, screen, spotlight, store, winshell
        from uninvited import listeners, ssh_pot
        F = receipts.FACTS
        self.assertEqual(F["feed_rebuild_s"], feeds.REFRESH_SECONDS)
        self.assertEqual(F["snapshot_every_s"], app.Hub.WARM_EVERY)
        self.assertEqual(F["snapshot_max_age_s"], app.Hub.WARM_KEYS[("snapshot",)])
        self.assertEqual(F["kpm_window_s"], self.default(app.Hub.kpm, "window"))
        self.assertIn(f"deque(maxlen={F['kpm_memory']})", inspect.getsource(app.Hub.__init__))
        self.assertEqual(F["retention_days"], core.DEFAULTS["retention_days"])
        self.assertEqual(F["feed_size"], core.DEFAULTS["feed_size"])
        self.assertEqual(F["counter_budget"], store.COUNTER_BUDGET)
        self.assertEqual(F["credstats_limit"], self.default(store.Store.cred_stats, "limit"))
        self.assertEqual(F["timeline_hours"], self.default(store.Store.timeline, "hours"))
        self.assertEqual(F["timeline_buckets"], self.default(store.Store.timeline, "buckets"))
        self.assertEqual(F["timeline_hours"] * 60 // F["timeline_buckets"], 10)   # "Events per 10 minutes"
        self.assertEqual(F["emerging_days"], self.default(store.Store.emerging, "days"))
        self.assertEqual(F["emerging_baseline_days"], self.default(store.Store.emerging, "baseline_days"))
        self.assertEqual(F["emerging_min_hosts"], self.default(store.Store.emerging, "min_hosts"))
        self.assertIn(f"fresh[:{F['emerging_list_max']}]", inspect.getsource(store.Store.emerging))
        self.assertEqual(F["spot_hourly_h"], spotlight.HOURLY_SPAN)
        self.assertEqual(F["spot_max_rows"], spotlight.MAX_ROWS)
        build = inspect.getsource(spotlight.build)
        self.assertIn(f"now - {F['spot_fallback_days']} * DAY", build)
        self.assertIn(f"now - {F['spot_max_days']} * DAY", build)
        self.assertIn(f"LIMIT {F['spot_droppers']}", build)
        self.assertEqual(F["campaign_hours"], campaigns.DEFAULT_HOURS)
        self.assertEqual(F["campaign_max_rows"], campaigns.MAX_ROWS)
        self.assertEqual(F["session_gap_s"], screen.SESSION_GAP)
        # Stage97: no per-connection cap. What is stored of typed commands is bounded per address (core.ShellGate),
        # and the receipts quote the defaults of that gate from the one place that sets them.
        gate = inspect.signature(core.ShellGate.__init__).parameters
        for fact, key in (("shell_repeat_keep", "repeat_keep"), ("shell_per_minute", "per_minute"),
                          ("shell_per_hour", "per_hour")):
            self.assertEqual(F[fact], core.DEFAULTS["shell"]["record"][key])
            self.assertEqual(F[fact], core.SHELL_RECORD_DEFAULTS[key])
            self.assertEqual(F[fact], gate[key].default)
            self.assertEqual(F[fact], getattr(core.ShellGate.from_cfg(core.Config({})), key))
        self.assertEqual((F["shell_repeat_keep"], F["shell_per_minute"], F["shell_per_hour"]), (5, 120, 1500))
        self.assertNotIn("shell_emits", F)
        self.assertFalse(hasattr(listeners.TelnetListener, "MAX_EMITS"))      # nothing stops recording at 60 any more
        self.assertFalse(hasattr(ssh_pot, "SHELL_EMITS"))
        for key in ("shell24", "ipCommands", "session"):
            limit = receipts.get(key)["limit"]
            self.assertIn("every typed command is answered", limit)
            self.assertIn("the first 5 times an hour", limit)
            self.assertIn("120 lines a minute or 1,500 an hour", limit)
            self.assertNotIn("only the first", limit)
        self.assertEqual(F["web_shell_steps"], winshell.MAX_STEPS)
        self.assertEqual(F["narrative_hours"], self.default(analyze.narrate, "hours"))
        from uninvited import pages_credentials, pages_exploits, pages_sessions, pages_visitors, timeline
        self.assertEqual(F["campaign_max_cluster"], campaigns.MAX_CLUSTER)
        self.assertEqual(F["campaign_max_list"], campaigns.MAX_LIST)
        self.assertEqual(F["group_rows"], timeline.GROUP_ROWS)
        self.assertEqual(F["group_hosts"], timeline.MAX_GROUP_HOSTS)
        self.assertEqual(F["visitor_fact_rows"], pages_visitors.FACT_ROWS)
        self.assertEqual(F["cred_min_hosts"], pages_credentials.MIN_HOSTS)
        self.assertEqual(F["cred_min_hosts"], app.WORDLIST_MIN_HOSTS)
        self.assertEqual(F["exploit_list_days"], pages_exploits.LIST_DAYS)
        self.assertEqual(F["exploit_detail_days"], pages_exploits.DETAIL_DAYS)
        self.assertEqual(F["exploit_downloads"], pages_exploits.MAX_DOWNLOADS)
        self.assertEqual(F["sessions_read_rows"], pages_sessions.READ_ROWS)
        self.assertEqual(F["sessions_repeat_s"], pages_sessions.REPEAT_WINDOW)

    def test_retention_is_filled_from_the_config_value(self):
        self.assertIn("(90 days)", receipts.get("emerging")["limit"])
        self.assertIn("(30 days)", receipts.get("emerging", retention_days=30)["limit"])


class _Collect(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.attrs = [], []

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        self.attrs.append((tag, d))
        if "id" in d:
            self.ids.append(d["id"])


class RenderTests(unittest.TestCase):
    def test_json_is_serialisable_and_links_to_the_page(self):
        body = receipts.as_json()
        json.dumps(body)
        self.assertEqual(body["page"], "/trust/receipts")
        self.assertEqual(set(body["receipts"]), set(receipts.keys()))
        self.assertEqual(body["receipts"]["total"]["href"], "/trust/receipts#rc-total")
        self.assertEqual(body["merged"], receipts.MERGED)

    def test_page_has_one_anchor_per_receipt_and_per_merged_key(self):
        page = receipts.render_html()
        p = _Collect()
        p.feed(page)
        self.assertEqual(len(p.ids), len(set(p.ids)))
        names = receipts.keys()
        for k in names:
            self.assertIn(f"rc-{k}", p.ids)
        for old in receipts.MERGED:
            self.assertIn(f"rc-{old}", p.ids)
        for tag, attrs in p.attrs:
            self.assertNotEqual(tag, "script")
            self.assertNotIn("style", attrs)
            self.assertFalse(any(a.startswith("on") for a in attrs), tag)

    def test_page_escapes(self):
        orig = receipts._RECEIPTS
        try:
            bad = receipts.Receipt("zzTest", "<b>x</b>", "a & b", "w", "/api/x", "<script>", "events")
            receipts._RECEIPTS = (*orig, bad)
            page = receipts.render_html()
        finally:
            receipts._RECEIPTS = orig
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)
        self.assertIn("a &amp; b", page)
        self.assertNotIn("<script>", page)

    def test_unknown_in_html(self):
        page = '<b data-rcpt="total">1</b><b data-rcpt=\'mix24\'>2</b><b data-rcpt="nope">3</b>'
        self.assertEqual(receipts.unknown_in_html(page), ["mix24", "nope"])
        self.assertEqual(receipts.unknown_in_html(page, strict=False), ["nope"])
        self.assertEqual(receipts.unknown_in_html(""), [])


if __name__ == "__main__":
    unittest.main()
