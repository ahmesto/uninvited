"""Workstream E, Windows side: neighbours, saved credentials and operator breadcrumbs on the IIS decoy."""
import os
import re
import unittest

from uninvited import honeytrap, winshell as W

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def out(cmd, sess=None):
    return W.shell(cmd, sess or W.Session())["out"].replace("\r\n", "\n")


class NeighbourTests(unittest.TestCase):
    def test_net_view_lists_machines_and_shares(self):
        text = out("net view")
        for name in ("DC01", "SQL01", "BACKUP01", "WS-OPS01"):
            self.assertIn(name, text)
        self.assertIn("iislogs", out("net view \\\\backup01"))
        self.assertIn("System error 53", out("net view \\\\nosuch"))
        self.assertIn("Access is denied", out("net view \\\\sql01"))

    def test_ping_and_nslookup_agree_on_the_domain_controller(self):
        ping = out("ping dc01")
        self.assertIn("[10.20.4.2]", ping)
        self.assertIn("TTL=128", ping)
        look = out("nslookup dc01.corp.local")
        self.assertIn("dc01.corp.local", look)
        self.assertIn("10.20.4.2", look)
        self.assertIn("TTL=128", out("ping sql01"))                 # stage97: sql01 is the Windows Server 2019 database box
        self.assertIn("TTL=64", out("ping backup01"))               # a Linux neighbour still answers as one
        self.assertIn("unreachable", out("ping 10.20.4.99"))
        self.assertEqual(out("ping dc01"), out("ping dc01"))

    def test_the_machine_is_a_member_of_the_domain_its_neighbours_are_in(self):
        # stage97: it said WORKGROUP while every neighbour, the hosts file and nltest said corp.local
        self.assertIn("corp.local", out("systeminfo | findstr /i domain"))
        self.assertNotIn("WORKGROUP", out("systeminfo") + out("wmic computersystem get domain,partofdomain /format:list"))
        self.assertIn("1355", out('net group "domain admins" /domain'))

    def test_domain_hints_exist_without_a_real_domain(self):
        self.assertIn("dc01.corp.local", out("nltest /dsgetdc:corp.local"))
        creds = out("cmdkey /list")
        self.assertIn("CORP\\svc_backup", creds)
        self.assertIn("backup01", creds)


class BreadcrumbTests(unittest.TestCase):
    def test_notes_script_and_rdp_files_are_there(self):
        s = W.Session()
        notes = W.shell("type C:\\Users\\Administrator\\Desktop\\ops-notes.txt", s)
        self.assertIn(W.OPS_PASSWORD, notes["out"])
        self.assertTrue(notes["honey"])
        script = W.shell("type C:\\inetpub\\scripts\\shiplogs.cmd", s)
        self.assertIn(W.SHIP_PASSWORD, script["out"])
        self.assertIn("dc01.rdp", out("dir C:\\Users\\Administrator\\Documents", s))
        rdp = out("type C:\\Users\\Administrator\\Documents\\dc01.rdp", s)
        self.assertIn("full address:s:10.20.4.2", rdp)
        self.assertIn("CORP\\svc_backup", rdp)

    def test_each_secret_is_labelled_for_reuse_tracing(self):
        labels = set()
        for value, label in W.PLANTED:
            self.assertEqual(honeytrap.label(value), label)
            self.assertIn(value, W.HONEY)
            labels.add(label)
        self.assertEqual(len(labels), len(W.PLANTED))

    def test_secrets_are_not_written_whole_in_the_source(self):
        with open(os.path.join(ROOT, "uninvited", "winshell.py"), encoding="utf-8") as fh:
            src = fh.read()
        for value, _ in W.PLANTED:
            self.assertNotIn(value, src)

    def test_the_scheduled_task_matches_the_script(self):
        text = out("schtasks /query /fo list /v | findstr /i NightlyLogShip")
        self.assertIn("NightlyLogShip", text)
        self.assertIn("backup01", out("type C:\\inetpub\\scripts\\shiplogs.cmd"))

    def test_hosts_file_names_the_neighbours(self):
        hosts = out("type C:\\Windows\\System32\\drivers\\etc\\hosts")
        for name in ("dc01", "sql01", "backup01"):
            self.assertIn(name, hosts)

    def test_no_em_dash_or_private_range_in_the_new_text(self):
        with open(os.path.join(ROOT, "uninvited", "winshell.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("\u2014", src)
        self.assertIsNone(re.search(r"10\.8\.", src))


if __name__ == "__main__":
    unittest.main()
