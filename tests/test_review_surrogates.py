"""Review finding: a lone surrogate from a JSON escape breaks the live feed.

A decoy that reads JSON (the AI endpoint, the container API) turns "\\ud800" in a request into a one
character string that cannot be written as UTF-8. The store keeps it (json.dumps escapes it), but every
reader that writes JSON as UTF-8 then fails: Starlette's JSONResponse (the feed and evidence routes) and
Hub._dump plus send_text (the live socket, where _send closes every client that raises).

The tests marked expectedFailure describe the fix the lead should make (one sanitising step in
core.Knock.__post_init__, so every decoy is covered). When the fix lands they turn into unexpected
successes: remove the decorator then.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import unittest

from uninvited import cloudpot, llmpot
from uninvited.core import Knock
from uninvited.store import Store

SUR = re.compile("[\ud800-\udfff]")
BAD = "x\\ud800y"                     # JSON text for one lone surrogate


def surrogate_paths(obj, where=""):
    if isinstance(obj, str):
        if SUR.search(obj):
            yield where
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from surrogate_paths(k, where + "/<key>")
            yield from surrogate_paths(v, where + "/" + str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from surrogate_paths(v, f"{where}[{i}]")


def llm_requests():
    yield "llm generate", llmpot.handle("POST", "/api/generate", {}, (f'{{"model":"llama3.1:8b","prompt":"hi {BAD}"}}').encode(), "203.0.113.5")
    yield "llm chat system", llmpot.handle("POST", "/api/chat", {}, (f'{{"model":"llama3.1:8b","messages":[{{"role":"system","content":"{BAD}"}},{{"role":"user","content":"{BAD}"}}]}}').encode(), "203.0.113.5")
    yield "llm pull", llmpot.handle("POST", "/api/pull", {}, (f'{{"model":"{BAD}"}}').encode(), "203.0.113.5")
    yield "llm tools", llmpot.handle("POST", "/v1/chat/completions", {}, (f'{{"model":"llama3.1:8b","messages":[{{"role":"user","content":"a"}}],"tools":[{{"function":{{"name":"{BAD}"}}}}]}}').encode(), "203.0.113.5")


def cloud_requests():
    cloudpot.reset()
    yield "docker create", cloudpot.handle("docker", "POST", "/containers/create", {}, (f'{{"Image":"alpine:latest","Cmd":["sh","-c","echo {BAD}"],"HostConfig":{{"Binds":["/{BAD}:/x"]}}}}').encode(), "203.0.113.7")
    yield "docker image", cloudpot.handle("docker", "POST", "/containers/create", {}, (f'{{"Image":"{BAD}","Cmd":["id"]}}').encode(), "203.0.113.7")
    yield "kube pod", cloudpot.handle("kube", "POST", "/api/v1/namespaces/default/pods", {}, (f'{{"metadata":{{"name":"a"}},"spec":{{"containers":[{{"name":"a","image":"{BAD}","command":["{BAD}"]}}]}}}}').encode(), "203.0.113.7")


def knock_from(record: dict) -> Knock:
    return Knock(proto="LLM", ip="203.0.113.5", port=11434, username=record.get("username"), password=record.get("password"),
                 lines=[tuple(x) for x in record["lines"]], detail=record["detail"])


def utf8_ok(obj) -> bool:
    try:
        json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


class Records(unittest.TestCase):
    def test_what_the_reply_carries_never_breaks_the_socket(self):
        """The bytes sent back to the visitor are fine; only the record is at issue."""
        for name, (status, headers, body, record) in list(llm_requests()) + list(cloud_requests()):
            with self.subTest(name):
                self.assertIsInstance(body, bytes)

    def test_BUG_knock_public_can_be_written_as_utf8(self):
        """What Hub._dump sends to every browser must encode, whatever a decoy put in a line."""
        for name, (status, headers, body, record) in list(llm_requests()) + list(cloud_requests()):
            with self.subTest(name):
                knock = knock_from(record)
                self.assertTrue(utf8_ok(knock.public()), f"{name}: lone surrogate in {sorted(set(surrogate_paths(knock.public())))}")

    def test_BUG_the_stored_detail_can_be_written_as_utf8(self):
        for name, (status, headers, body, record) in list(llm_requests()) + list(cloud_requests()):
            with self.subTest(name):
                knock = knock_from(record)
                self.assertTrue(utf8_ok(knock.detail), f"{name}: lone surrogate in {sorted(set(surrogate_paths(knock.detail)))}")


class ThroughTheStore(unittest.TestCase):
    def setUp(self):
        self.store = Store(os.path.join(tempfile.mkdtemp(), "s.db"))

    def tearDown(self):
        self.store.close()

    def test_BUG_a_surrogate_in_a_line_does_not_poison_the_feed(self):
        """One request with the escape in it must not make /api/feed fail for as long as the row is kept."""
        from starlette.responses import JSONResponse
        _name, (_status, _headers, _body, record) = next(llm_requests())
        self.store.record(knock_from(record))
        rows = self.store.feed("ALL", 20)
        self.assertTrue(rows)
        JSONResponse({"feed": rows})                 # UnicodeEncodeError when the string is kept as it came

    def test_a_clean_row_is_served(self):
        from starlette.responses import JSONResponse
        self.store.record(Knock(proto="LLM", ip="203.0.113.5", port=11434, lines=[("exploit", "LLM Discovery")], detail={}))
        JSONResponse({"feed": self.store.feed("ALL", 20)})


if __name__ == "__main__":
    unittest.main()
