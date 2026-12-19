"""Review finding: a planted secret must never be stored whole, and the site is public.

honeytrap.mark replaces a planted value in the username, the password and the raw request. The record a
web style decoy builds (lines and detail) is stored and shown as it is, so a visitor who puts a stolen key
in a header, an address or a model name has it written into the evidence view whole. Anyone reading the
public site can then copy a "planted" key from it and use it, which fakes a honey reuse.

Tests marked expectedFailure describe the fix (one scrub of every string in lines and detail, in
honeytrap.mark, so each decoy is covered). They turn into unexpected successes when it lands: remove the
decorator then.
"""
from __future__ import annotations

import json
import unittest

from uninvited import cloudpot, honeytrap, llmpot
from uninvited.core import Knock

LLM_SECRETS = [("LLM API key", llmpot.HONEY_KEY), ("AWS key id", llmpot.linuxshell.AWS_ID), ("AWS secret", llmpot.linuxshell.AWS_SECRET)]
MODEL = b'{"model":"llama3.1:8b","prompt":"hi"}'


def stored(record: dict) -> str:
    return json.dumps([record["lines"], record["detail"], record.get("username"), record.get("password")], default=str)


def after_mark(record: dict) -> str:
    """What the store would keep: the record as a Knock, after honeytrap.mark."""
    knock = Knock(proto="LLM", ip="203.0.113.5", port=11434, username=record.get("username"), password=record.get("password"),
                  lines=[tuple(x) for x in record["lines"]], detail=json.loads(json.dumps(record["detail"], default=str)))
    honeytrap.mark(knock)
    return json.dumps([knock.lines, knock.detail, knock.username, knock.password], default=str)


def llm_cases(secret: str):
    j = lambda d: json.dumps(d).encode()  # noqa: E731
    yield "path", ("POST", "/api/generate?key=" + secret, {}, MODEL)
    yield "user agent", ("POST", "/api/generate", {"user-agent": "tool " + secret}, MODEL)
    yield "host header", ("POST", "/api/generate", {"host": secret}, MODEL)
    yield "model name", ("POST", "/api/generate", {}, j({"model": secret, "prompt": "hi"}))
    yield "pull", ("POST", "/api/pull", {}, j({"model": secret}))
    yield "push", ("POST", "/api/push", {}, j({"model": secret}))
    yield "copy", ("POST", "/api/copy", {}, j({"source": "llama3.1:8b", "destination": secret}))
    yield "blob", ("POST", "/api/blobs/" + secret, {}, b"")
    yield "tool name", ("POST", "/v1/chat/completions", {}, j({"model": "llama3.1:8b", "messages": [{"role": "user", "content": "a"}],
                                                              "tools": [{"function": {"name": secret}}]}))


def cloud_cases(secret: str):
    j = lambda d: json.dumps(d).encode()  # noqa: E731
    yield "docker image", ("docker", "POST", "/containers/create", {}, j({"Image": secret}))
    yield "docker bind", ("docker", "POST", "/containers/create", {}, j({"Image": "alpine:latest", "HostConfig": {"Binds": ["/" + secret + ":/x"]}}))
    yield "kube image", ("kube", "POST", "/api/v1/namespaces/default/pods", {}, j({"metadata": {"name": "a"}, "spec": {"containers": [{"name": "a", "image": secret, "command": ["x", secret]}]}}))


class ScrubbedToday(unittest.TestCase):
    """Fields that already keep the value out (these must stay that way)."""

    def test_llm_prompt_history_and_auth_never_keep_the_value(self):
        j = lambda d: json.dumps(d).encode()  # noqa: E731
        for label, secret in LLM_SECRETS:
            for where, req in (("prompt", ("POST", "/api/generate", {}, j({"model": "llama3.1:8b", "prompt": secret}))),
                               ("history", ("POST", "/api/chat", {}, j({"model": "llama3.1:8b", "messages": [{"role": "user", "content": secret}, {"role": "user", "content": "x"}]}))),
                               ("system", ("POST", "/api/chat", {}, j({"model": "llama3.1:8b", "messages": [{"role": "system", "content": secret}, {"role": "user", "content": "x"}]}))),
                               ("bearer", ("POST", "/api/generate", {"authorization": "Bearer " + secret}, MODEL))):
                with self.subTest(label=label, where=where):
                    _status, _hdrs, _body, rec = llmpot.handle(*req, "203.0.113.5")
                    self.assertNotIn(secret, stored(rec))

    def test_cloud_command_env_and_path_never_keep_the_value(self):
        cloudpot.reset()
        secret = cloudpot.SECRETS[0][0]
        j = lambda d: json.dumps(d).encode()  # noqa: E731
        for where, req in (("cmd", ("docker", "POST", "/containers/create", {}, j({"Image": "alpine:latest", "Cmd": ["echo", secret]}))),
                           ("env", ("docker", "POST", "/containers/create", {}, j({"Image": "alpine:latest", "Env": ["K=" + secret]}))),
                           ("path", ("docker", "GET", "/containers/json?x=" + secret, {}, b"")),
                           ("agent", ("docker", "GET", "/version", {"user-agent": secret}, b""))):
            with self.subTest(where):
                _status, _hdrs, _body, rec = cloudpot.handle(*req, "203.0.113.7")
                self.assertNotIn(secret, stored(rec))

    def test_a_planted_key_in_a_prompt_is_flagged_as_reuse(self):
        _status, _hdrs, _body, rec = llmpot.handle("POST", "/api/generate", {}, json.dumps({"model": "llama3.1:8b", "prompt": llmpot.HONEY_KEY}).encode(), "203.0.113.5")
        self.assertEqual(rec["honey"], "LLM API key")


class StoredWholeToday(unittest.TestCase):
    def test_BUG_llm_fields_a_visitor_controls_keep_a_planted_value(self):
        for label, secret in LLM_SECRETS:
            for where, req in llm_cases(secret):
                with self.subTest(label=label, where=where):
                    _status, _hdrs, _body, rec = llmpot.handle(*req, "203.0.113.5")
                    self.assertNotIn(secret, after_mark(rec))

    def test_BUG_cloud_fields_a_visitor_controls_keep_a_planted_value(self):
        for where, req in cloud_cases(cloudpot.SECRETS[0][0]):
            cloudpot.reset()
            with self.subTest(where):
                _status, _hdrs, _body, rec = cloudpot.handle(*req, "203.0.113.7")
                self.assertNotIn(cloudpot.SECRETS[0][0], after_mark(rec))

    def test_BUG_honeytrap_raw_scrub_leaves_the_tail_of_a_long_key(self):
        """SECRETS holds the first 20 characters of the LLM key, and mark() replaces only that prefix, so the
        stored raw request keeps the rest of the key."""
        key = llmpot.HONEY_KEY
        knock = Knock(proto="HTTP", ip="203.0.113.5", port=80, detail={}, raw=("POST / HTTP/1.1\r\nAuthorization: Bearer " + key + "\r\n\r\n").encode())
        honeytrap.mark(knock)
        self.assertNotIn(key[20:], knock.raw.decode())


if __name__ == "__main__":
    unittest.main()
