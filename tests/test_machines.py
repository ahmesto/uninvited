"""One machine map (audit M27) and one prompt rule (audit B6)."""
import os
import re
import unittest

from uninvited import core, estate, linuxshell, machines, winshell

PKG = os.path.join(os.path.dirname(__file__), "..", "uninvited")

# A {"cmd": ..., "out": ...} shell step written into a knock's detail.
WRITES_SHELL = re.compile(r"""(?:"shell":\s*\[\{"cmd"|\["shell"\]\s*=\s*\[\{"cmd")""")
PROTO_ASSIGN = re.compile(r"""\bproto\s*=\s*"([A-Z0-9]+)\"""")


def source(name):
    with open(os.path.join(PKG, name), encoding="utf-8") as fh:
        return fh.read()


class MapTests(unittest.TestCase):
    def test_every_known_protocol_maps_to_a_machine_or_explicit_none(self):
        for proto in core.PROTO_LABELS:
            mid = machines.machine_of(proto)
            self.assertTrue(mid is None or mid in machines.MACHINES, proto)

    def test_the_mapping(self):
        self.assertEqual(machines.machine_of("SSH"), "mail")
        self.assertEqual(machines.machine_of("TNET"), "mail")
        self.assertEqual(machines.machine_of("FTP"), "mail")
        self.assertEqual(machines.machine_of("IIS"), "srv-web04")
        self.assertEqual(machines.machine_of("RDP"), "srv-web04")
        self.assertEqual(machines.machine_of("iis"), "srv-web04")
        for proto in ("HTTP", "SMTP", "MYSQL", "REDIS", "CAM", "MODBUS", "", None, "ALL", "NOPE"):
            self.assertIsNone(machines.machine_of(proto), proto)

    def test_tag_carries_id_and_label(self):
        self.assertEqual(machines.tag("TNET"), {"machine": "mail", "machine_label": "mail"})
        self.assertEqual(machines.tag("IIS"), {"machine": "srv-web04", "machine_label": "SRV-WEB04"})
        self.assertEqual(machines.tag("HTTP"), {"machine": None, "machine_label": None})

    def test_one_door_per_protocol(self):
        protos = [d.proto for m in machines.MACHINES.values() for d in m.doors]
        self.assertEqual(len(protos), len(set(protos)))
        for p in protos:
            self.assertIn(p, core.PROTO_LABELS)


class EstateTests(unittest.TestCase):
    def test_labels_are_the_shells_own_host_names(self):
        self.assertEqual(machines.MACHINES["mail"].label, linuxshell.HOST)
        self.assertEqual(machines.MACHINES["srv-web04"].label, winshell.HOST)

    def test_machines_are_estate_hosts_and_their_doors_are_estate_ports(self):
        hosts = {h["name"]: h for h in estate.HOSTS}
        for m in machines.MACHINES.values():
            h = hosts[m.estate_host]
            self.assertEqual(m.os, h["os"])
            self.assertEqual(m.fqdn, h["fqdn"])
            for d in m.doors:
                self.assertIn(d.port, h["ports"], f"{m.id} {d.proto}")
            self.assertEqual(m.kind, "windows" if "Windows" in h["os"] else "linux")

    def test_public_carries_no_address(self):
        for row in machines.public_table():
            self.assertNotIn("ip", row)
            self.assertNotRegex(repr(row), r"\d+\.\d+\.\d+\.\d+")


class ShellWriterTests(unittest.TestCase):
    """Every pot module that writes cmd/out shell lines maps to a machine."""

    def writers(self):
        found = {}
        for name in sorted(os.listdir(PKG)):
            if name.endswith(".py"):
                src = source(name)
                hits = [m.start() for m in WRITES_SHELL.finditer(src)]
                if hits:
                    found[name] = (src, hits)
        return found

    def test_every_writer_is_listed(self):
        self.assertEqual(set(self.writers()), set(machines.SHELL_WRITERS))

    def test_each_writer_writes_under_its_listed_protocol(self):
        for name, (src, hits) in self.writers().items():
            want = machines.SHELL_WRITERS[name]
            if name == "personas.py":
                # personas.iis writes the steps; listeners.IisListener (proto IIS) is the one that serves it.
                for at in hits:
                    self.assertEqual(re.findall(r"\ndef (\w+)\(", src[:at])[-1], "iis")
                lst = source("listeners.py")
                cls = re.search(r"class IisListener\(.*?(?=\nclass )", lst, re.S).group(0)
                self.assertIn(f'proto = "{want}"', cls)
                self.assertIn("personas.iis(", cls)
                continue
            for at in hits:
                self.assertEqual(PROTO_ASSIGN.findall(src[:at])[-1], want, f"{name} at {at}")

    def test_each_writer_protocol_reaches_a_shell(self):
        for name, proto in machines.SHELL_WRITERS.items():
            mid = machines.machine_of(proto)
            self.assertIsNotNone(mid, name)
            roles = {d.proto: d.role for d in machines.MACHINES[mid].doors}
            self.assertEqual(roles[proto], "shell", name)

    def test_shell_doors_are_exactly_the_writers(self):
        shells = {d.proto for m in machines.MACHINES.values() for d in m.doors if d.role == "shell"}
        self.assertEqual(shells, set(machines.SHELL_WRITERS.values()))


class CountTests(unittest.TestCase):
    def test_count_from_enabled_services(self):
        self.assertEqual(machines.machine_count([]), 0)
        self.assertEqual(machines.machine_count(["HTTP", "SMTP", "MYSQL"]), 0)
        self.assertEqual(machines.machine_count(["SSH"]), 1)
        self.assertEqual(machines.machine_count(["SSH", "TNET", "FTP"]), 1)
        self.assertEqual(machines.machine_count(["ssh", "IIS"]), 2)
        self.assertEqual(machines.machine_count(["RDP"]), 1)

    def test_count_accepts_a_config(self):
        cfg = core.Config({"services": [{"proto": "TNET", "port": 2323}, {"proto": "IIS", "port": 8081},
                                        {"proto": "HTTP", "port": 8080}]})
        self.assertEqual(machines.machine_count(cfg), 2)
        self.assertEqual([m["id"] for m in machines.public_table(cfg)], ["mail", "srv-web04"])


class PromptTests(unittest.TestCase):
    def test_linux_prompt_comes_from_the_login(self):
        self.assertEqual(machines.prompt_for("mail", "user"), "user@mail:~$")
        self.assertEqual(machines.prompt_for("mail", "deploy"), "deploy@mail:~$")
        self.assertEqual(machines.prompt_for("mail", "root"), "root@mail:~#")
        self.assertEqual(machines.prompt_for("mail", "admin"), "root@mail:~#")
        self.assertIsNone(machines.prompt_for("mail", None))

    def test_linux_prompt_matches_the_shell(self):
        # The prompt the pretend shell itself prints at the home directory, stripped as steps store it.
        for user in ("user", "root", "admin", "Ubnt-1", "<b>x</b>"):
            sess = linuxshell.Sessions().get("192.0.2.1", linuxshell.shell_user(user), "ssh", 0.0)
            self.assertEqual(machines.prompt_for("mail", user), sess.prompt().strip(), user)

    def test_prompt_is_safe_text(self):
        p = machines.prompt_for("mail", "<script>alert(1)</script>")
        self.assertRegex(p, r"^[a-z0-9_]+@mail:~[$#]$")

    def test_windows_and_unknown(self):
        self.assertEqual(machines.prompt_for("srv-web04", "anyone"), winshell.START_CWD + ">")
        self.assertEqual(machines.prompt_for(machines.MACHINES["srv-web04"], None), winshell.START_CWD + ">")
        self.assertIsNone(machines.prompt_for("nope", "root"))
        self.assertIsNone(machines.prompt_for(None, "root"))


if __name__ == "__main__":
    unittest.main()
