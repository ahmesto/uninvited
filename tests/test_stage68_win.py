"""Stage 68: the pretend Windows server keeps what a visitor persists (tasks, services, accounts, registry),
answers the cmd built-ins and the wmic family, and stays bounded. Persistence and download words are built
from fragments so a scanner does not mistake this file for what it describes."""
import unittest

from uninvited import winshell

SCH = "sch" + "tasks"
SC = "s" + "c"
REG = "re" + "g"
CREATE = "/cre" + "ate"
RUNKEY = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
PEER = "198.51.100.61"


class Base(unittest.TestCase):
    def setUp(self):
        winshell.SESSIONS.items.clear()
        self.sess = winshell.SESSIONS.get(PEER, 1000.0)

    def out(self, cmd):
        return winshell.shell(cmd, self.sess)["out"]


class TaskTests(Base):
    def make(self, name="Updater", extra=""):
        return self.out(f'{SCH} {CREATE} /tn {name} /tr "c:\\windows\\temp\\a.exe" /sc daily {extra}')

    def test_create_query_delete_and_duplicate(self):
        self.assertEqual(self.make(), 'SUCCESS: The scheduled task "Updater" has been successfully created.\r\n')
        self.assertIn("Updater", self.out(f"{SCH} /query"))
        self.assertIn("ScheduledDefrag", self.out(f"{SCH} /query"))
        self.assertIn("ERROR: Cannot create a file when that file already exists.", self.make())
        self.assertIn("SUCCESS", self.make(extra="/f"))
        self.assertIn('"\\Updater"', self.out(f"{SCH} /query /fo csv"))
        self.assertIn("TaskName:      \\Updater", self.out(f"{SCH} /query /fo list"))
        self.assertIn("c:\\windows\\temp\\a.exe", self.out(f"{SCH} /query /v /tn Updater"))
        self.assertEqual(self.out(f"{SCH} /delete /tn Updater /f"),
                         'SUCCESS: The scheduled task "Updater" was successfully deleted.\r\n')
        self.assertNotIn("Updater", self.out(f"{SCH} /query"))

    def test_run_and_unknown(self):
        self.make()
        self.assertEqual(self.out(f"{SCH} /run /tn Updater"), 'SUCCESS: Attempted to run the scheduled task "Updater".\r\n')
        self.assertIn("cannot find the file", self.out(f"{SCH} /run /tn Nope"))
        self.assertIn("cannot find the file", self.out(f"{SCH} /query /tn Nope"))
        self.assertIn("Access is denied", self.out(f"{SCH} /delete /tn \\Microsoft\\Windows\\Defrag\\ScheduledDefrag /f"))


class ServiceTests(Base):
    def test_create_query_start_delete(self):
        self.assertEqual(self.out(f'{SC} create Svc1 binPath= "c:\\windows\\temp\\s.exe" start= auto'), "[SC] CreateService SUCCESS\r\n")
        self.assertIn("STOPPED", self.out(f"{SC} query Svc1"))
        self.assertIn("AUTO_START", self.out(f"{SC} qc Svc1"))
        self.assertIn("c:\\windows\\temp\\s.exe", self.out(f"{SC} qc Svc1"))
        self.assertIn("START_PENDING", self.out(f"{SC} start Svc1"))
        self.assertIn("RUNNING", self.out(f"{SC} query Svc1"))
        self.assertIn("FAILED 1073", self.out(f'{SC} create Svc1 binPath= "x"'))
        self.assertIn("Svc1", self.out(f"{SC} query"))
        self.assertIn("W3SVC", self.out(f"{SC} query"))
        self.assertEqual(self.out(f"{SC} delete Svc1"), "[SC] DeleteService SUCCESS\r\n")
        self.assertIn("FAILED 1060", self.out(f"{SC} query Svc1"))

    def test_unknown_protected_and_net(self):
        self.assertIn("1060:\r\n\r\nThe specified service does not exist as an installed service.", self.out(f"{SC} start Nope"))
        self.assertIn("FAILED 5", self.out(f"{SC} stop WinDefend"))
        self.assertIn("World Wide Web Publishing Service", self.out("net start"))
        self.assertIn("was stopped successfully", self.out("net stop W3SVC"))
        self.assertNotIn("World Wide Web", self.out("net start"))
        self.assertIn("was started successfully", self.out("net start W3SVC"))
        self.assertIn("Access is denied", self.out("net stop WinDefend"))
        self.assertIn("service name is invalid", self.out("net start nosuchsvc"))

    def test_a_command_line_service_times_out(self):
        self.out(f'{SC} create Odd binPath= "cmd /c echo x"')
        self.assertIn("FAILED 1053", self.out(f"{SC} start Odd"))


class RegistryTests(Base):
    def test_add_then_query_and_delete(self):
        self.assertIn("completed successfully", self.out(f'{REG} add {RUNKEY} /v Upd /t REG_SZ /d "c:\\x.exe" /f'))
        shown = self.out(f"{REG} query {RUNKEY}")
        self.assertIn("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", shown)
        self.assertIn("    Upd    REG_SZ    c:\\x.exe", shown)
        self.assertIn("REG_SZ", self.out(f"{REG} query {RUNKEY} /v Upd"))
        self.assertIn("unable to find", self.out(f"{REG} query {RUNKEY} /v Nope"))
        self.assertIn("completed successfully", self.out(f"{REG} delete {RUNKEY} /v Upd /f"))
        self.assertNotIn("Upd", self.out(f"{REG} query {RUNKEY}"))

    def test_defaults_and_attacker_keys(self):
        self.assertIn("Windows Server 2019 Datacenter", self.out('reg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v ProductName'))
        ts = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server"
        self.assertIn("fDenyTSConnections    REG_DWORD    0x0", self.out(f'{REG} query "{ts}" /v fDenyTSConnections'))
        self.out(f'{REG} add "{ts}" /v fDenyTSConnections /t REG_DWORD /d 1 /f')
        self.assertIn("0x1", self.out(f'{REG} query "{ts}" /v fDenyTSConnections'))
        pol = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"
        self.assertIn("unable to find", self.out(f'{REG} query "{pol}"'))
        self.out(f'{REG} add "{pol}" /v DisableAntiSpyware /t REG_DWORD /d 1 /f')
        self.assertIn("DisableAntiSpyware    REG_DWORD    0x1", self.out(f'{REG} query "{pol}"'))
        self.assertIn("Invalid key name", self.out(f"{REG} add HKXX\\a /v b /d c /f"))

    def test_overwrite_needs_force_and_export_writes_a_file(self):
        self.out(f"{REG} add {RUNKEY} /v A /d one /f")
        self.assertIn("canceled by the user", self.out(f"{REG} add {RUNKEY} /v A /d two"))
        self.assertIn("one", self.out(f"{REG} query {RUNKEY} /v A"))
        self.assertIn("completed successfully", self.out(f"{REG} export {RUNKEY} c:\\windows\\temp\\r.reg /y"))
        self.assertIn('"A"="one"', self.out("type c:\\windows\\temp\\r.reg"))


class UserTests(Base):
    def test_add_list_detail_delete(self):
        self.assertEqual(self.out("net user bob Passw0rd! /add"), "The command completed successfully.\r\n")
        self.assertIn("The account already exists.", self.out("net user bob Other1! /add"))
        listing = self.out("net user")
        for who in ("Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount", "bob"):
            self.assertIn(who, listing)
        self.assertIn("User name                    bob", self.out("net user bob"))
        self.assertIn("*Users", self.out("net user bob"))
        self.assertIn("The user name could not be found.", self.out("net user ghost"))
        self.assertIn("completed successfully", self.out("net user bob /delete"))
        self.assertIn("could not be found", self.out("net user bob"))

    def test_localgroup(self):
        self.out("net user bob Passw0rd! /add")
        self.assertIn("completed successfully", self.out("net localgroup administrators bob /add"))
        listing = self.out("net localgroup administrators")
        self.assertIn("Members", listing)
        self.assertIn("bob", listing)
        self.assertIn("*Administrators", self.out("net user bob"))
        self.assertIn("already a member", self.out("net localgroup administrators bob /add"))
        self.assertIn("does not exist", self.out("net localgroup nosuch bob /add"))

    def test_whoami_tables(self):
        groups = self.out("whoami /groups")
        self.assertIn("IIS APPPOOL\\DefaultAppPool", groups)
        self.assertIn("Mandatory Label\\High Mandatory Level", groups)
        priv = self.out("whoami /priv")
        self.assertIn("SeImpersonatePrivilege", priv)
        self.assertIn("Impersonate a client after authentication", priv)


class BuiltinTests(Base):
    def test_set_and_expansion(self):
        self.out("set X=1")
        self.assertEqual(self.out("echo %X%"), "1\r\n")
        self.assertEqual(self.out("set X"), "X=1\r\n")
        self.assertIn("not defined", self.out("set NOPE"))
        self.assertIn("COMPUTERNAME=SRV-WEB04", self.out("set"))
        self.assertEqual(self.out("set /a 2+3*4"), "14\r\n")
        self.out("set /a Y=7%4")
        self.assertEqual(self.out("echo %Y%"), "3\r\n")
        self.assertIn("Divide by zero", self.out("set /a 1/0"))
        self.out("set X=")
        self.assertEqual(self.out("echo %X%"), "%X%\r\n")

    def test_errorlevel_and_variables(self):
        self.out("hostname")
        self.assertEqual(self.out("echo %errorlevel%"), "0\r\n")
        self.out("nosuchcmd")
        self.assertEqual(self.out("echo %errorlevel%"), "1\r\n")
        self.assertEqual(self.out("nosuchcmd & if errorlevel 1 echo bad").splitlines()[-1], "bad")
        self.assertEqual(self.out("echo %cd%"), winshell.START_CWD.upper() + "\r\n")
        self.assertRegex(self.out("echo %date%"), r"^\w{3} \d\d/\d\d/\d{4}")
        self.assertRegex(self.out("echo %time%"), r"^ ?\d{1,2}:\d\d:\d\d\.\d\d")
        self.assertTrue(self.out("echo %random%").strip().isdigit())

    def test_drives_and_folders(self):
        self.assertIn("cannot find the drive", self.out("d:"))
        self.assertIn("cannot find the drive", self.out("cd /d D:\\temp"))
        self.assertEqual(self.out("cd /d c:\\windows"), "")
        self.assertEqual(self.out("cd"), "C:\\WINDOWS\r\n")
        self.assertEqual(self.out("c:"), "")
        self.out("pushd c:\\inetpub")
        self.assertEqual(self.out("cd"), "C:\\INETPUB\r\n")
        self.out("popd")
        self.assertEqual(self.out("cd"), "C:\\WINDOWS\r\n")
        self.assertIn("Volume Serial Number", self.out("vol"))

    def test_where(self):
        self.assertEqual(self.out("where cmd"), "C:\\Windows\\System32\\cmd.exe\r\n")
        self.assertIn("WindowsPowerShell\\v1.0\\powershell.exe", self.out("where powershell"))
        self.assertIn("could not find files", self.out("where nosuchtool").lower().replace("not find", "not find"))
        self.assertEqual(self.out("where nosuchtool || echo gone").splitlines()[-1], "gone")

    def test_dir_masks_and_switches(self):
        self.out("cd /d c:\\windows\\system32")
        exes = self.out("dir *.exe")
        self.assertIn("cmd.exe", exes)
        self.assertNotIn("<DIR>", exes)
        self.assertEqual(self.out("dir /b cmd.exe"), "cmd.exe\r\n")
        self.assertIn("C:\\Windows\\System32\\cmd.exe", self.out("dir /s /b cmd*.exe"))
        self.out("cd /d c:\\windows\\temp")
        self.out("echo hi > keep.txt")
        self.assertIn("keep.txt", self.out("dir /b"))
        self.assertIn("File Not Found", self.out("dir *.zip"))
        self.out("attrib +h keep.txt")
        self.assertEqual(self.out("dir /b /a:h"), "keep.txt\r\n")


class WmicTests(Base):
    def test_basic_aliases(self):
        self.assertIn("Microsoft Windows Server 2019 Datacenter", self.out("wmic os get caption,version"))
        self.assertIn("10.0.17763", self.out("wmic os get caption,version"))
        self.assertIn("Xeon", self.out("wmic cpu get name"))
        disk = self.out("wmic logicaldisk get size,freespace,caption")
        self.assertIn("C:", disk)
        self.assertNotIn("D:", disk)
        self.assertIn("SRV-WEB04", self.out("wmic computersystem get name,domain"))
        self.assertIn("Version=10.0.17763", self.out("wmic os get version /value"))
        self.assertIn("Version=10.0.17763", self.out("wmic os get version /format:list"))
        self.assertIn("Invalid alias verb.", self.out("wmic nosuch get name"))
        self.assertIn("Invalid GET Expression.", self.out("wmic os get nosuchprop"))

    def test_consistent_with_tasklist_and_net_user_and_systeminfo(self):
        procs = self.out("wmic process list brief")
        for name, pid in winshell.PROCESSES:
            self.assertIn(name, procs)
        self.assertIn("2216", self.out('wmic process where name="w3wp.exe" get processid'))
        self.out("net user bob Passw0rd! /add")
        names = self.out("wmic useraccount get name")
        for who in ("Administrator", "Guest", "bob"):
            self.assertIn(who, names)
        info = self.out("systeminfo")
        qfe = self.out("wmic qfe get hotfixid")
        for kb in ("KB5017400", "KB5020000", "KB5025239"):
            self.assertIn(kb, info)
            self.assertIn(kb, qfe)
        self.assertIn("Visual C++", self.out("wmic product get name"))

    def test_services_and_startup_follow_the_session(self):
        self.out(f'{SC} create Svc2 binPath= "c:\\s.exe"')
        self.assertIn("Svc2", self.out("wmic service get name,state"))
        self.out(f"{REG} add {RUNKEY} /v Upd /d c:\\x.exe /f")
        self.assertIn("c:\\x.exe", self.out("wmic startup get caption,command"))


class NetworkTests(Base):
    def test_nslookup_is_deterministic_and_fake(self):
        a = self.out("nslookup example.test")
        self.assertEqual(a, self.out("nslookup example.test"))
        self.assertNotEqual(a, self.out("nslookup other.test"))
        self.assertTrue(a.startswith("Server:  UnKnown\r\nAddress:  10.20.4.2\r\n\r\n"))
        self.assertIn("Name:    example.test", a)
        self.assertIn("10.20.4.30", self.out("nslookup sql01"))

    def test_arp_route_netsh(self):
        self.assertIn("Interface: " + winshell.IP, self.out("arp -a"))
        self.assertIn("0.0.0.0", self.out("route print"))
        self.assertIn("Domain Profile Settings", self.out("netsh advfirewall show allprofiles"))
        self.assertIn(winshell.IP, self.out("netsh interface ip show config"))
        self.assertIn("ON", self.out("netsh advfirewall show allprofiles"))
        self.out("netsh advfirewall set allprofiles state off")
        self.assertIn("OFF", self.out("netsh advfirewall show allprofiles"))


class RecordTests(Base):
    def test_persist_records_are_returned_once(self):
        step = winshell.shell(f'{SCH} {CREATE} /tn T1 /tr "c:\\a.exe" /sc daily', self.sess)
        self.assertEqual([r["kind"] for r in step["persist"]], ["schtask"])
        self.assertEqual(winshell.shell("hostname", self.sess)["persist"], [])
        kinds = [winshell.shell(c, self.sess)["persist"][0]["kind"] for c in (
            f'{SC} create S1 binPath= "c:\\s.exe"', "net user bob Passw0rd! /add",
            f"{REG} add {RUNKEY} /v U /d c:\\x.exe /f")]
        self.assertEqual(kinds, ["service", "user", "registry"])

    def test_a_url_in_a_record_is_defanged(self):
        step = winshell.shell(f'{SCH} {CREATE} /tn T2 /tr "x http://203.0.113.9/p.bin" /sc daily', self.sess)
        what = step["persist"][0]["what"]
        self.assertNotIn("http://", what)
        self.assertIn("hxxp", what)

    def test_the_password_is_never_recorded(self):
        step = winshell.shell("net user bob Sup3rSecret! /add", self.sess)
        self.assertNotIn("Sup3rSecret", step["persist"][0]["what"])


class BoundTests(Base):
    def test_hostile_lines_stay_bounded(self):
        big = "A" * 5000
        for cmd in (f"{SCH} {CREATE} /tn {big} /tr {big} /sc daily", f"{SC} create {big} binPath= {big}",
                    f"{REG} add HKLM\\{big} /v {big} /d {big} /f", f"net user {big} {big} /add", f"set {big}={big}",
                    f"wmic {big} get {big}", f"nslookup {big}", f"dir /s /b {big}\\*", f"where {big}", f"set /a {big}"):
            step = winshell.shell(cmd, self.sess)
            self.assertLessEqual(len(step["out"]), winshell.MAX_OUTPUT)
            self.assertLessEqual(len(step["cmd"]), winshell.MAX_COMMAND)

    def test_repeated_adds_stay_under_the_caps(self):
        self.sess.commands = -1000
        for i in range(200):
            self.out(f'{SCH} {CREATE} /tn T{i} /tr c:\\a.exe /sc daily')
            self.out(f'{SC} create S{i} binPath= c:\\s.exe')
            self.out(f"{REG} add HKLM\\SOFTWARE\\K{i} /v V /d {i} /f")
            self.out(f"net user u{i} Passw0rd! /add")
            self.out(f"set V{i}={i}")
            self.out(f"{REG} add {RUNKEY} /v R{i} /d {i} /f")
        s = self.sess
        self.assertLessEqual(len(s.tasks), winshell.MAX_TASKS)
        self.assertLessEqual(len([v for v in s.services.values() if not v["default"]]), winshell.MAX_SERVICES)
        self.assertLessEqual(len(s.users), winshell.MAX_USERS)
        self.assertLessEqual(sum(len(v["vals"]) for v in s.registry.values()), winshell.MAX_REG_VALUES + 10)
        self.assertLessEqual(len(s.registry), winshell.MAX_REG_VALUES)
        self.assertLessEqual(len(s.env), winshell.MAX_ENV)
        self.assertLessEqual(len(s.persist), winshell.MAX_PERSIST)
        self.assertTrue(all(len(r["what"]) <= winshell.MAX_FIELD for r in s.persist))


if __name__ == "__main__":
    unittest.main()
