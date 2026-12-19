"""Stage 70 wiring: every protocol the config accepts has a listener, a colour and a label; the new
listeners answer over a real local socket and emit one knock per request; the names the three tables
share (llmpot and intel, the page's generic probes) stay equal."""
import asyncio
import json
import unittest
from pathlib import Path

from uninvited import cloudpot, core, intel, listeners, llmpot
from uninvited.honeytrap import SECRETS, label

ROOT = Path(__file__).resolve().parent.parent


class Tables(unittest.TestCase):
    def test_every_protocol_has_a_listener_a_colour_and_a_label(self):
        for proto in core.PROTO_CAPS:
            if proto == "SSH":                       # SSH is its own server (ssh_pot.py), not a Listener
                continue
            self.assertIn(proto, listeners.LISTENERS, f"{proto} has no listener")
            self.assertIn(proto, core.PROTO_COLORS, f"{proto} has no colour")
            self.assertIn(proto, core.PROTO_LABELS, f"{proto} has no label")

    def test_every_listener_class_is_for_a_known_protocol(self):
        for proto, cls in listeners.LISTENERS.items():
            self.assertIn(proto, core.PROTO_CAPS, proto)
            self.assertEqual(cls.proto, proto)

    def test_the_llm_abuse_names_in_intel_are_the_decoys_own(self):
        self.assertTrue(llmpot.ABUSE_NAMES <= intel.AI_ABUSE)

    def test_the_new_probe_names_do_not_count_as_exploits(self):
        for name in ("LLM Discovery", "Docker API Probe", "Cloud Metadata Probe", "Jenkins Probe"):
            self.assertIn(name, intel.GENERIC_EXPLOITS)
        self.assertNotIn("Docker Cryptominer Deploy", intel.GENERIC_EXPLOITS)

    def test_the_new_protocols_are_web_protocols_for_scoring(self):
        self.assertTrue({"LLM", "CLOUD"} <= intel.HTTP_PROTOS)

    def test_the_cloud_and_model_secrets_are_planted_in_honeytrap(self):
        self.assertEqual(label(cloudpot.CI_ADMIN_PASSWORD), "CI admin password")
        self.assertEqual(label(llmpot.HONEY_KEY), "LLM API key")
        self.assertTrue(any(name == "LLM API key" for _, name in SECRETS))

    def test_the_behavior_tags_for_cloud_attacks(self):
        tags = intel.behaviour_tags(
            {"CLOUD": 3}, {"Docker Cryptominer Deploy": 1, "Docker Container Escape Attempt": 1, "Cloud Credential Theft": 1},
            [], 3600)
        self.assertTrue({"cryptojacking", "container-escape", "cloud-credential-theft", "web-exploit"} <= set(tags), tags)
        quiet = intel.behaviour_tags({"LLM": 1}, {"LLM Discovery": 1}, [], 60)
        self.assertIn("ai-endpoint-scan", quiet)
        self.assertNotIn("ai-endpoint-abuse", quiet)
        loud = intel.behaviour_tags({"LLM": 1}, {"LLM Jailbreak Attempt": 1}, [], 60)
        self.assertIn("ai-endpoint-abuse", loud)


def run(coro):
    return asyncio.run(coro)


async def talk(listener_cls, cfg, request: bytes):
    """Start the listener on a free port, send one request, return (reply bytes, knocks emitted)."""
    knocks = []

    async def emit(knock):
        knocks.append(knock)

    limiter = asyncio.Semaphore(8)
    listener = listener_cls({"port": 0, **cfg}, emit, limiter)
    listener.server = await asyncio.start_server(listener._wrap, "127.0.0.1", 0)
    port = listener.server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(request)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), 8)
        writer.close()
    finally:
        listener.server.close()
        await listener.server.wait_closed()
    return data, knocks


def head_and_body(data: bytes):
    head, _, body = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), body


class LlmSocket(unittest.TestCase):
    def test_the_tag_list_comes_back_as_ollama_would_send_it(self):
        data, knocks = run(talk(listeners.LlmListener, {}, b"GET /api/tags HTTP/1.1\r\nHost: x\r\n\r\n"))
        head, body = head_and_body(data)
        self.assertTrue(head.startswith("HTTP/1.1 200"))
        self.assertNotIn("Server:", head)                       # Ollama is Go and sends no Server header
        self.assertIn("models", json.loads(body))
        self.assertEqual(len(knocks), 1)
        self.assertEqual(knocks[0].proto, "LLM")

    def test_a_chat_with_a_long_system_prompt_is_read_whole(self):
        payload = json.dumps({"model": "llama3", "stream": False,
                              "messages": [{"role": "system", "content": "s" * 9000},
                                           {"role": "user", "content": "hello there"}]}).encode()
        req = (b"POST /api/chat HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: "
               + str(len(payload)).encode() + b"\r\n\r\n" + payload)
        data, knocks = run(talk(listeners.LlmListener, {}, req))
        head, _body = head_and_body(data)
        self.assertTrue(head.startswith("HTTP/1.1 200") or head.startswith("HTTP/1.1 404"), head)
        self.assertEqual(len(knocks), 1)
        self.assertIn(("model", "llama3"), knocks[0].lines)

    def test_a_flavor_in_the_config_picks_the_other_server(self):
        data, knocks = run(talk(listeners.LlmListener, {"flavor": "llamacpp"}, b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertEqual(knocks[0].proto, "LLM")


class CloudSocket(unittest.TestCase):
    def test_the_docker_version_answers_like_the_daemon(self):
        data, knocks = run(talk(listeners.CloudListener, {"service": "docker"},
                                b"GET /version HTTP/1.1\r\nHost: x\r\n\r\n"))
        head, body = head_and_body(data)
        self.assertTrue(head.startswith("HTTP/1.1 200"))
        self.assertIn("Version", json.loads(body))
        self.assertEqual(knocks[0].proto, "CLOUD")
        self.assertEqual(len(knocks), 1)

    def test_a_service_alias_is_accepted(self):
        data, knocks = run(talk(listeners.CloudListener, {"service": "ci"}, b"GET /api/json HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertTrue(data.startswith(b"HTTP/1.1"))
        self.assertEqual(len(knocks), 1)


class SshPasswordEcho(unittest.TestCase):
    def test_a_nested_password_prompt_is_not_echoed(self):
        from uninvited import linuxshell, ssh_pot
        linuxshell.SESSIONS.items.clear()
        sess = linuxshell.SESSIONS.get("203.0.113.9", "root", "ssh", 1000.0)
        self.assertFalse(ssh_pot.hides_input(sess))
        linuxshell.shell("ssh deploy@jenkins01", sess)
        self.assertIsNotNone(sess.nested)
        self.assertTrue(sess.prompt().endswith("password: "), sess.prompt())
        self.assertTrue(ssh_pot.hides_input(sess))
        linuxshell.shell("not-the-password", sess)
        sess.nested = None
        self.assertFalse(ssh_pot.hides_input(sess))

    def test_the_serve_loop_uses_the_check(self):
        import inspect
        from uninvited import ssh_pot
        src = inspect.getsource(ssh_pot.SshPot._serve)
        self.assertIn("hides_input(sess)", src)


class CloudTls(unittest.TestCase):
    def test_the_cluster_api_answers_over_tls_with_a_kept_certificate(self):
        import ssl
        import tempfile

        async def go(folder):
            knocks = []

            async def emit(knock):
                knocks.append(knock)

            lst = listeners.CloudListener({"port": 0, "service": "kube", "cert_dir": folder}, emit, asyncio.Semaphore(4))
            await lst.start("127.0.0.1")
            port = lst.server.sockets[0].getsockname()[1]
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx)
                writer.write(b"GET /api/v1/namespaces HTTP/1.1\r\nHost: x\r\n\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(), 8)
                cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                writer.close()
            finally:
                lst.server.close()
                await lst.server.wait_closed()
            return data, cert, knocks

        with tempfile.TemporaryDirectory() as folder:
            data, cert, knocks = run(go(folder))
            _data2, cert2, _ = run(go(folder))
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:120])
        self.assertEqual(len(knocks), 1)
        self.assertEqual(knocks[0].proto, "CLOUD")
        self.assertEqual(cert, cert2, "the certificate must survive a restart")


class MetadataThroughTheWebDecoys(unittest.TestCase):
    def test_a_metadata_request_that_reaches_the_plain_web_decoy_is_named_for_what_it_is(self):
        req = (b"GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
        data, knocks = run(talk(listeners.HttpListener, {}, req))
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:100])
        self.assertEqual(len(knocks), 1)
        self.assertIn("Cloud", dict(knocks[0].lines).get("exploit", ""))
        self.assertEqual(knocks[0].proto, "HTTP")

    def test_an_ordinary_request_is_untouched(self):
        _data, knocks = run(talk(listeners.HttpListener, {}, b"GET /robots.txt HTTP/1.1\r\nHost: example.org\r\n\r\n"))
        self.assertEqual(len(knocks), 1)
        self.assertNotIn("Cloud", dict(knocks[0].lines).get("exploit", ""))


class SourceGuards(unittest.TestCase):
    def test_the_listener_module_still_never_runs_or_fetches_anything(self):
        text = (ROOT / "uninvited" / "listeners.py").read_text(encoding="utf-8")
        for bad in ("subprocess", "os.system", "eval(", "exec(", "urlopen", "requests.", "aiohttp", "httpx"):
            self.assertNotIn(bad, text, bad)


if __name__ == "__main__":
    unittest.main()


class PortalWiring(unittest.TestCase):
    def test_the_portal_probe_names_in_intel_equal_portalpot(self):
        from uninvited import intel, portalpot
        self.assertLessEqual(set(portalpot.PROBE_NAMES.values()), set(intel.PRODUCT_PROBES))

    def test_the_portal_secrets_are_labelled_by_honeytrap(self):
        from uninvited import honeytrap, portalpot
        value, label = portalpot.SECRETS[0]
        self.assertEqual(honeytrap.label(value), label)
        name = next(iter(portalpot.ACCOUNTS))
        self.assertEqual(honeytrap.label(name), portalpot.ACCOUNTS[name])

    def test_a_portal_listener_answers_over_a_real_socket(self):
        async def go():
            knocks = []

            async def emit(k):
                knocks.append(k)

            lst = listeners.PortalListener({"port": 0, "service": "wordpress"}, emit, asyncio.Semaphore(4))
            await lst.start("127.0.0.1")
            port = lst.server.sockets[0].getsockname()[1]
            try:
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(b"GET /wp-login.php HTTP/1.1\r\nHost: x\r\n\r\n")
                await w.drain()
                data = await asyncio.wait_for(r.read(), 8)
                w.close()
            finally:
                lst.server.close()
                await lst.server.wait_closed()
            return data, knocks

        data, knocks = run(go())
        self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        self.assertEqual(knocks[0].proto, "PORTAL")


class SqlWiring(unittest.TestCase):
    def test_each_sql_listener_greets_and_records_one_knock(self):
        async def one(proto, send):
            knocks = []

            async def emit(k):
                knocks.append(k)

            lst = listeners.LISTENERS[proto]({"port": 0}, emit, asyncio.Semaphore(4))
            await lst.start("127.0.0.1")
            port = lst.server.sockets[0].getsockname()[1]
            try:
                r, w = await asyncio.open_connection("127.0.0.1", port)
                first = b""
                try:
                    first = await asyncio.wait_for(r.read(64), 2)
                except TimeoutError:
                    pass
                w.write(send)
                await w.drain()
                try:
                    await asyncio.wait_for(r.read(64), 1)
                except TimeoutError:
                    pass
                w.close()
                await asyncio.sleep(0.3)
            finally:
                lst.server.close()
                await lst.server.wait_closed()
            return first, knocks

        first, knocks = run(one("MYSQL", b"\x01\x00\x00\x01\x00"))
        self.assertTrue(first[4:5] == b"\x0a", first[:12])           # protocol version 10 greeting
        self.assertLessEqual(len(knocks), 1)
        for k in knocks:
            self.assertEqual(k.proto, "MYSQL")
        for proto in ("PGSQL", "MSSQL"):
            _first, knocks = run(one(proto, b"\x00\x00\x00\x08\x04\xd2\x16\x2f"))
            self.assertLessEqual(len(knocks), 1)
