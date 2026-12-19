"""The replay player's logic (validate, schedule, fmt) run under Node. Skipped when Node is not installed.

The DOM half of the player is checked by hand in a browser; these cover the parts that decide what is
shown and when, and that a hostile or broken replay cannot make the player do more than show text.
"""
import json
import os
import shutil
import subprocess
import unittest

from uninvited import casefile
import itertools

NODE = shutil.which("node")
PLAYER = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "static", "replay.js")).replace("\\", "/")
BASE = 1765500000


def run(js, data=None):
    code = f"const R = require({json.dumps(PLAYER)});\nconst input = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n{js}"
    proc = subprocess.run([NODE, "-e", code], input=json.dumps(data), capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return json.loads(proc.stdout)


@unittest.skipUnless(NODE, "node is not installed")
class Player(unittest.TestCase):
    def test_validate_keeps_known_fields_in_time_order(self):
        out = run("console.log(JSON.stringify(R.validate(input)))", {
            "title": "t", "timing": "per-connection", "machine": {"host": "mail", "extra": "x"},
            "steps": [{"t": 5, "cmd": "b", "out": "2", "evil": "<script>"}, {"t": 1, "cmd": "a", "out": "1"}, {"t": 5, "cmd": "c"}]})
        self.assertEqual([s["cmd"] for s in out["steps"]], ["a", "b", "c"])
        self.assertEqual(out["timing"], "per-connection")
        self.assertEqual(set(out["steps"][0]), {"t", "cmd", "out", "note", "prompt"})
        self.assertNotIn("extra", out["machine"])

    def test_validate_refuses_what_it_cannot_play(self):
        for bad in (None, 5, "x", [], {}, {"steps": []}, {"steps": "no"}, {"steps": [None, 3, "x"]}):
            self.assertIsNone(run("console.log(JSON.stringify(R.validate(input)))", bad), bad)

    def test_validate_bounds_everything(self):
        out = run("console.log(JSON.stringify(R.validate(input)))", {
            "title": "T" * 1000, "steps": [{"t": i, "cmd": "c" * 5000, "out": "o" * 20000, "note": "n" * 1000} for i in range(900)]})
        self.assertEqual(len(out["steps"]), 500)
        self.assertEqual(len(out["title"]), 160)
        self.assertEqual(len(out["steps"][0]["cmd"]), 300)
        self.assertEqual(len(out["steps"][0]["out"]), 4000)
        self.assertEqual(len(out["steps"][0]["note"]), 200)

    def test_bad_times_do_not_break_the_order(self):
        out = run("console.log(JSON.stringify(R.validate(input).steps.map(s => s.t)))",
                  {"steps": [{"t": "x", "cmd": "a"}, {"t": -4, "cmd": "b"}, {"t": 7, "cmd": "c"}, {"t": None, "cmd": "d"}, {"t": "Infinity", "cmd": "e"}]})
        self.assertEqual(out, sorted(out))
        self.assertTrue(all(isinstance(t, (int, float)) and t >= 0 for t in out))

    def test_schedule_runs_forward_and_never_overlaps(self):
        steps = [{"t": 0, "cmd": "uname -a", "out": "x\ny"}, {"t": 0, "cmd": "id", "out": ""}, {"t": 3, "cmd": "ls", "out": "a"}, {"t": 4000, "cmd": "w", "out": "b"}]
        plan = run("console.log(JSON.stringify(R.schedule(R.validate(input))))", {"steps": steps})
        ev = plan["events"]
        self.assertEqual(len(ev), 4)
        for e in ev:
            self.assertLess(e["start"], e["outAt"])
            self.assertLessEqual(e["outAt"], e["end"])
        for a, b in itertools.pairwise(ev):
            self.assertLessEqual(a["end"], b["start"])
        self.assertGreater(plan["duration"], ev[-1]["end"])

    def test_steps_in_one_second_are_spaced_out(self):
        plan = run("console.log(JSON.stringify(R.schedule(R.validate(input))))", {"steps": [{"t": 0, "cmd": "a"}, {"t": 0, "cmd": "b"}, {"t": 0, "cmd": "c"}]})
        starts = [e["start"] for e in plan["events"]]
        self.assertEqual(len(set(starts)), 3)
        self.assertGreaterEqual(starts[1] - plan["events"][0]["end"], 0.5)

    def test_a_long_silence_is_shortened_and_marked(self):
        plan = run("console.log(JSON.stringify(R.schedule(R.validate(input))))", {"steps": [{"t": 0, "cmd": "a"}, {"t": 7200, "cmd": "b"}, {"t": 7201, "cmd": "c"}]})
        ev = plan["events"]
        self.assertEqual(ev[0]["silence"], 0)
        self.assertEqual(ev[1]["silence"], 7200)
        self.assertEqual(ev[2]["silence"], 0)
        self.assertLess(plan["duration"], 20)

    def test_the_time_a_session_takes_is_bounded_by_its_length_not_its_clock(self):
        plan = run("console.log(JSON.stringify(R.schedule(R.validate(input))))", {"steps": [{"t": i * 100000, "cmd": "x" * 300, "out": "y\n" * 500} for i in range(500)]})
        self.assertLess(plan["duration"], 500 * 10)

    def test_fmt(self):
        out = run("console.log(JSON.stringify([0, 1.4, 89, 90, 600, 5399, 5400, 7500, 7199, 86400, -3, 1e9].map(R.fmt)))", None)
        self.assertEqual(out[:3], ["0 s", "1 s", "89 s"])
        self.assertEqual(out[3], "2 min")
        self.assertEqual(out[4], "10 min")
        self.assertEqual(out[6], "1 h 30 min")
        self.assertEqual(out[8], "2 h")
        self.assertEqual(out[10], "0 s")

    def test_what_casefile_writes_is_what_the_player_accepts(self):
        recs = [{"ts": BASE + i * 60, "ip": "203.0.113.9", "proto": "TNET", "port": 23, "username": "root", "password": "xc3511", "kind": "attack",
                 "detail": {"login": "accepted", "shell": [{"cmd": "uname -a", "out": "Linux mail"}, {"cmd": "id", "out": "uid=0(root)"}]}} for i in range(3)]
        rp = casefile.build(recs, case_id="203.0.113.9")["replays"][0]
        out = run("const v = R.validate(input); console.log(JSON.stringify({n: v.steps.length, t: v.timing, p: v.machine.prompt, d: R.schedule(v).duration}))", rp)
        self.assertEqual(out["n"], 6)
        self.assertEqual(out["t"], "per-connection")
        self.assertEqual(out["p"], "root@mail:~#")
        self.assertGreater(out["d"], 0)

    def test_a_hostile_replay_stays_text(self):
        evil = "<img src=x onerror=alert(1)>"
        v = run("console.log(JSON.stringify(R.validate(input)))", {"title": evil, "machine": {"prompt": evil}, "steps": [{"t": 0, "cmd": evil, "out": evil, "note": evil, "prompt": evil}]})
        self.assertEqual(v["steps"][0]["cmd"], evil)          # kept as the characters they are; the player only ever sets textContent
        with open(PLAYER.replace("/", os.sep), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("innerHTML", src)


if __name__ == "__main__":
    unittest.main()
