"""The invented estate: deterministic, bounded, fake in the ways that matter, and wired to honey reuse."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

from uninvited import estate, honeytrap, linuxshell, winshell

SOURCE = Path(estate.__file__).read_text(encoding="utf-8")
ALL_TABLES = [(db, t) for db, tables in estate.DATABASES.items() for t in tables]


def _cells(limit=300):
    for db, table in ALL_TABLES:
        for row in estate.rows(db, table, 0, limit):
            for cell in row:
                yield db, table, cell


class SourceGuard(unittest.TestCase):
    def test_the_module_runs_nothing_and_touches_nothing(self):
        for banned in (r"\beval\(", r"\bexec\(", r"\bopen\(", r"import os\b", r"from os\b", r"subprocess", r"socket",
                       r"\bimport random\b", r"urllib", r"requests", r"\bsys\.modules\b"):
            self.assertIsNone(re.search(banned, SOURCE), banned)

    def test_no_em_dash(self):
        self.assertNotIn(chr(0x2014), SOURCE)


class Determinism(unittest.TestCase):
    def test_same_call_same_answer(self):
        for db, table in ALL_TABLES:
            self.assertEqual(estate.rows(db, table, 3, 7), estate.rows(db, table, 3, 7))

    def test_a_row_does_not_depend_on_the_window_it_was_read_in(self):
        for db, table in ALL_TABLES:
            if estate.row_count(db, table) < 10:
                continue
            whole = estate.rows(db, table, 0, 10)
            self.assertEqual(whole[5], estate.rows(db, table, 5, 1)[0], (db, table))

    def test_another_process_agrees(self):
        code = ("from uninvited import estate as e; import json; "
                "print(json.dumps([e.rows('orders','customers',0,3), e.credential('mysql'), e.rows('ops','app_settings',0,30)]))")
        out = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, '.'); " + code],
                             capture_output=True, text=True, timeout=60, cwd=str(Path(__file__).resolve().parent.parent))
        self.assertEqual(out.returncode, 0, out.stderr)
        mine = json.loads(json.dumps([estate.rows("orders", "customers", 0, 3), estate.credential("mysql"),
                                      estate.rows("ops", "app_settings", 0, 30)]))
        self.assertEqual(json.loads(out.stdout), mine)


class Catalogue(unittest.TestCase):
    def test_every_table_has_rows_of_the_right_width(self):
        for db, table in ALL_TABLES:
            width = len(estate.DATABASES[db][table])
            self.assertGreater(estate.row_count(db, table), 0, (db, table))
            got = estate.rows(db, table, 0, 25)
            self.assertTrue(got, (db, table))
            for r in got:
                self.assertEqual(len(r), width, (db, table))

    def test_ids_count_up_from_one(self):
        for db, table in ALL_TABLES:
            ids = [r[0] for r in estate.rows(db, table, 0, 20)]
            self.assertEqual(ids, list(range(1, len(ids) + 1)), (db, table))

    def test_limits_and_bad_input(self):
        self.assertEqual(len(estate.rows("orders", "orders", 0, 10**9)), estate.MAX_LIMIT)
        self.assertEqual(estate.rows("orders", "orders", 0, 0), [])
        self.assertEqual(estate.rows("orders", "orders", -5, 2), estate.rows("orders", "orders", 0, 2))
        self.assertEqual(estate.rows("nope", "nope"), [])
        self.assertEqual(estate.rows("orders", "customers", 10**9, 5), [])
        self.assertEqual(estate.rows("orders", "customers", "x", 5), [])
        self.assertEqual(estate.row_count("nope", "nope"), 0)
        last = estate.row_count("orders", "customers")
        self.assertEqual(len(estate.rows("orders", "customers", last - 2, 50)), 2)

    def test_the_last_row_of_every_table_builds(self):
        for db, table in ALL_TABLES:
            n = estate.row_count(db, table)
            self.assertEqual(len(estate.rows(db, table, n - 1, 5)), 1, (db, table))

    def test_every_service_has_databases_that_exist(self):
        for svc in ("mysql", "postgres", "mssql", "mongo", "elastic"):
            dbs = estate.databases_for(svc)
            self.assertTrue(dbs, svc)
            for db in dbs:
                self.assertIn(db, estate.DATABASES)
        self.assertEqual(estate.databases_for("redis"), [])
        covered = {db for svc in estate.SERVICE_DBS for db in estate.SERVICE_DBS[svc]}
        self.assertEqual(covered, set(estate.DATABASES))

    def test_docs_and_columns(self):
        d = estate.docs("intranet", "vault", 0, 3)
        self.assertEqual(list(d[0]), [c for c, _t in estate.columns("intranet", "vault")])
        self.assertEqual(estate.docs("nope", "x"), [])

    def test_the_named_staff_come_first_and_match_between_tables(self):
        emp = estate.rows("hr", "employees", 0, len(estate.STAFF))
        usr = estate.rows("ops", "users", 0, len(estate.STAFF))
        for e, u, s in zip(emp, usr, estate.STAFF):
            self.assertEqual(e[1], s[0])
            self.assertEqual(u[1], s[1])
            self.assertEqual(e[2], s[1] + "@" + estate.DOMAIN)

    def test_nobody_manages_themselves(self):
        for r in estate.rows("hr", "employees", 0, 214):
            self.assertNotEqual(r[0], r[5])

    def test_password_hashes_look_like_bcrypt_and_differ(self):
        users = estate.rows("ops", "users", 0, 200)
        hashes = [u[3] for u in users]
        self.assertEqual(len(set(hashes)), len(hashes))
        for h in hashes:
            self.assertRegex(h, r"^\$2b\$12\$[./A-Za-z0-9]{53}$")


class FakeInTheRightWays(unittest.TestCase):
    def test_card_numbers_always_fail_the_luhn_check(self):
        for i in range(3000):
            number = estate._card(i)
            self.assertFalse(estate.luhn_valid(number), number)
            self.assertTrue(number.startswith("9999 0000"), number)

    def test_the_luhn_check_itself_is_right(self):
        self.assertTrue(estate.luhn_valid("4111 1111 1111 1111"))
        self.assertFalse(estate.luhn_valid("4111 1111 1111 1112"))
        self.assertFalse(estate.luhn_valid("7"))

    def test_no_cell_anywhere_is_a_valid_card_number(self):
        for db, table, cell in _cells():
            text = str(cell)
            digits = re.sub(r"[ \-]", "", text)
            if digits.isdigit() and 13 <= len(digits) <= 19:
                self.assertFalse(estate.luhn_valid(digits), (db, table, text))
            for run in re.findall(r"\d{13,19}", text):
                self.assertFalse(estate.luhn_valid(run), (db, table, run))

    def test_no_dump_holds_a_valid_card_number(self):
        for db in estate.DATABASES:
            text = estate.dump(db, max_bytes=300000)
            for run in re.findall(r"\d{13,19}", re.sub(r"[ -]", "", text)):
                self.assertFalse(estate.luhn_valid(run), (db, run))

    def test_every_address_and_site_is_on_a_reserved_name(self):
        pat_mail = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)")
        pat_url = re.compile(r"https?://([A-Za-z0-9.-]+)")
        ok = (".test", ".local", ".invalid", ".example")
        seen = 0
        texts = [str(c) for _d, _t, c in _cells()] + [estate.dump(db, max_bytes=200000) for db in estate.DATABASES]
        texts += [str(v) for _k, _t, v in estate.redis_keys()] + [c["value"] for c in estate._CRUMBS]
        for text in texts:
            for host in pat_mail.findall(text) + pat_url.findall(text):
                host = host.rstrip(".").lower()
                if re.fullmatch(r"[0-9.]+(:[0-9]+)?", host) or "@" in host:
                    continue
                seen += 1
                self.assertTrue(host.endswith(ok), host)
        self.assertGreater(seen, 100)

    def test_phone_numbers_use_fiction_ranges(self):
        for r in estate.rows("orders", "customers", 0, 400):
            self.assertRegex(r[4], r"^\+\d{1,3} [\d ]*(0|555 0|496 0|5550 |5555 )\d*$")

    def test_the_company_and_domain_are_plainly_fictional(self):
        self.assertTrue(estate.DOMAIN.endswith(".test"))
        self.assertEqual(estate.lore()["domain"], estate.DOMAIN)

    def test_api_keys_share_the_prefix_the_honey_list_knows(self):
        for r in estate.rows("ops", "api_keys", 0, 96):
            self.assertTrue(r[3].startswith(estate.API_KEY_PREFIX))
            self.assertEqual(honeytrap.label(r[3]), "Orrinvale customer API key")


class Credentials(unittest.TestCase):
    def test_every_service_has_a_login(self):
        seen = set()
        for svc in estate.SERVICES:
            user, pw = estate.credential(svc)
            self.assertTrue(user)
            self.assertGreaterEqual(len(pw), 12, svc)
            seen.add(pw)
        self.assertEqual(len(seen), len(estate.SERVICES))
        self.assertEqual(set(estate.SERVICES), {"mysql", "postgres", "mssql", "redis", "mongo", "elastic", "ssh", "ftp"})

    def test_unknown_service_is_an_error(self):
        with self.assertRaises(ValueError):
            estate.credential("oracle")
        with self.assertRaises(ValueError):
            estate.label_for("oracle")

    def test_the_passwords_are_registered_with_honeytrap(self):
        for svc in estate.SERVICES:
            _u, pw = estate.credential(svc)
            self.assertEqual(honeytrap.label(pw), estate.label_for(svc), svc)
            self.assertEqual(honeytrap.label("x" + pw + "y"), estate.label_for(svc))
        self.assertEqual(honeytrap.label(estate.ELASTIC_API_KEY), "search Elastic api key")
        self.assertEqual(honeytrap.label(estate.SSH_KEY_PATH), "deploy SSH key file")

    def test_the_account_names_are_registered_but_default_is_not(self):
        self.assertEqual(honeytrap.label("ov_orders_app"), "planted account name (mysql)")
        self.assertIsNone(honeytrap.label("default"))
        for svc in estate.SERVICES:
            user = estate.credential(svc)[0]
            if user != "default":
                self.assertIn(user, honeytrap.ACCOUNTS)

    def test_existing_honey_labels_are_unchanged(self):
        self.assertEqual(honeytrap.label(winshell.DB_PASSWORD), "database password")
        self.assertEqual(honeytrap.label(linuxshell.SMTP_PASSWORD), "mail password")
        self.assertEqual(honeytrap.label("svc_orders"), "planted account name")

    def test_a_login_with_a_planted_password_is_flagged_and_scrubbed(self):
        _u, pw = estate.credential("redis")
        knock = SimpleNamespace(proto="REDIS", username="default", password=pw, raw=b"", detail={}, lines=[])
        self.assertEqual(honeytrap.mark(knock), "cache Redis password")
        self.assertNotIn(pw, knock.password)
        self.assertEqual(knock.detail["honey_reuse"]["what"], "cache Redis password")

    def test_accepts(self):
        user, pw = estate.credential("mysql")
        self.assertEqual(estate.accepts("mysql", user, pw), "admin")
        self.assertIsNone(estate.accepts("mysql", user, pw + "x"))
        self.assertIsNone(estate.accepts("mysql", "root", pw))
        self.assertIsNone(estate.accepts("nope", user, pw))
        self.assertEqual(estate.accepts("redis", "", estate.credential("redis")[1]), "admin")
        self.assertEqual(estate.accepts("mssql", "svc_orders", winshell.DB_PASSWORD), "entry")
        self.assertEqual(estate.accepts("postgres", "svc_orders", "pw", entry_password="pw"), "entry")
        self.assertIsNone(estate.accepts("redis", "svc_orders", winshell.DB_PASSWORD))
        self.assertIsNone(estate.accepts("ssh", "svc_orders", winshell.DB_PASSWORD))
        self.assertIsNone(estate.accepts("mysql", "svc_orders", 12345))


class Trail(unittest.TestCase):
    def test_every_login_is_planted_somewhere_and_every_crumb_is_really_in_the_data(self):
        for svc in estate.SERVICES:
            places = estate.trail_for(estate.label_for(svc))
            self.assertGreaterEqual(len(places), 1, svc)
        for crumb in estate._CRUMBS:
            svc = crumb["service"]
            self.assertIn(crumb["leads_to"], estate.SERVICES)
            if crumb["kind"] in ("row", "doc"):
                texts = [" ".join(str(c) for c in r) for r in estate.rows(crumb["db"], crumb["table"], 0, 100)]
                self.assertTrue(any(crumb["value"] in t for t in texts), crumb["name"])
                self.assertIn(crumb["service"], [s for s, dbs in estate.SERVICE_DBS.items() if crumb["db"] in dbs])
            elif crumb["kind"] == "key":
                self.assertTrue(any(k == crumb["name"] and v == crumb["value"] for k, _t, v in estate.redis_keys()))
            self.assertIn(svc, ("mysql", "postgres", "mssql", "redis", "mongo", "elastic", "ssh", "ftp"))

    def test_breadcrumbs_returns_copies_for_that_service_only(self):
        mine = estate.breadcrumbs("mysql")
        self.assertTrue(mine)
        self.assertTrue(all(c["service"] == "mysql" for c in mine))
        mine[0]["value"] = "changed"
        self.assertNotEqual(estate.breadcrumbs("mysql")[0]["value"], "changed")
        self.assertEqual(estate.breadcrumbs("oracle"), [])

    def test_trail_for_has_no_secret_values_and_accepts_the_bare_secret(self):
        pw = estate.credential("redis")[1]
        by_label = estate.trail_for("cache Redis password")
        self.assertEqual(by_label, estate.trail_for(pw))
        self.assertTrue(by_label)
        self.assertNotIn(pw, json.dumps(by_label))
        self.assertEqual(estate.trail_for("no such label"), [])

    def test_trail_text_names_where_it_was_planted(self):
        text = estate.trail_text("cache Redis password")
        self.assertIn("redis.password", text)
        self.assertEqual(estate.trail_text("no such label"), "")

    def test_the_trail_is_one_connected_walk(self):
        # starting from the shell's planted database login, the logins reach every service
        reach, frontier = {"mysql", "postgres", "mssql"}, ["mysql", "postgres", "mssql"]
        while frontier:
            svc = frontier.pop()
            for c in estate.breadcrumbs(svc):
                if c["leads_to"] not in reach:
                    reach.add(c["leads_to"])
                    frontier.append(c["leads_to"])
        self.assertEqual(reach, set(estate.SERVICES))

    def test_planted_values_appear_in_the_crumb_text(self):
        for c in estate._CRUMBS:
            secret = estate.credential(c["leads_to"])[1]
            if c["leads_to"] == "elastic" and c["service"] == "redis":
                secret = estate.ELASTIC_API_KEY
            self.assertIn(secret, c["value"], c["name"])


class Dump(unittest.TestCase):
    def test_a_dump_looks_like_mysqldump_and_is_bounded(self):
        text = estate.dump("orders", ["customers"], max_bytes=3000)
        self.assertTrue(text.startswith("-- MySQL dump 10.13"))
        self.assertIn("CREATE TABLE `customers`", text)
        self.assertIn("INSERT INTO `customers` VALUES (1,", text)
        self.assertLessEqual(len(text), 3000)
        self.assertIn("-- Dump completed on", text)

    def test_the_cap_holds_whatever_is_asked(self):
        self.assertLessEqual(len(estate.dump("orders", max_bytes=10**12)), estate.MAX_DUMP)
        self.assertLessEqual(len(estate.dump("orders", max_bytes=1)), 400)
        for db in estate.DATABASES:
            self.assertLessEqual(len(estate.dump(db, max_bytes=5000)), 5000)

    def test_rows_per_table_are_capped(self):
        text = estate.dump("orders", ["customers"], max_bytes=estate.MAX_DUMP)
        self.assertEqual(text.count("INSERT INTO"), estate.DUMP_ROWS)

    def test_dialects_and_quoting(self):
        pg = estate.dump("hr", ["employees"], dialect="postgres")
        self.assertIn("PostgreSQL database dump", pg)
        self.assertIn('INSERT INTO "employees"', pg)
        ms = estate.dump("hr", ["employees"], dialect="mssql")
        self.assertIn("[employees]", ms)
        self.assertEqual(estate._sql_literal("O'Brien\\", "varchar(9)", "mysql"), "'O\\'Brien\\\\'")
        self.assertEqual(estate._sql_literal("O'Brien", "varchar(9)", "postgres"), "'O''Brien'")
        self.assertEqual(estate._sql_literal(None, "int", "mysql"), "NULL")
        self.assertEqual(estate._sql_literal("12.50", "decimal(9,2)", "mysql"), "12.50")

    def test_unknown_input(self):
        self.assertEqual(estate.dump("nope"), "")
        self.assertIn("CREATE TABLE", estate.dump("ops", ["users", "nope"]))
        self.assertNotIn("nope", estate.dump("ops", ["nope"]))

    def test_the_planted_logins_show_up_in_a_dump(self):
        text = estate.dump("ops", ["app_settings"])
        self.assertIn(estate.credential("redis")[1], text)


class Lore(unittest.TestCase):
    def test_hosts_are_unique_and_on_the_invented_network(self):
        ips = [h["ip"] for h in estate.HOSTS]
        names = [h["name"] for h in estate.HOSTS]
        self.assertEqual(len(set(ips)), len(ips))
        self.assertEqual(len(set(names)), len(names))
        for ip in ips:
            self.assertRegex(ip, r"^10\.20\.4\.\d{1,3}$")

    def test_the_roster_agrees_with_the_two_shells(self):
        by = {h["name"]: h for h in estate.HOSTS}
        self.assertEqual(by["mail"]["ip"], linuxshell.IP)
        self.assertEqual(by["web04"]["ip"], winshell.IP)
        self.assertEqual(by["ws-ops01"]["ip"], linuxshell.ADMIN_IP)
        for name, ip in (("sql01", "10.20.4.30"), ("backup01", "10.20.4.31"), ("vpn01", "10.20.4.40"), ("jenkins01", "10.20.4.50"),
                         ("dc01", "10.20.4.2"), ("relay01", "10.20.4.9")):
            self.assertEqual(by[name]["ip"], ip)

    def test_the_roles_asked_for_exist(self):
        roles = {h["role"] for h in estate.HOSTS}
        for want in ("web", "db-prod", "db-replica", "backup", "vpn", "ci", "files", "mail"):
            self.assertIn(want, roles)
        for h in estate.HOSTS:
            self.assertTrue(h["persona"])

    def test_every_credential_endpoint_is_a_host_in_the_roster(self):
        ips = {h["ip"] for h in estate.HOSTS}
        for svc, (ip, _port) in estate.ENDPOINTS.items():
            self.assertIn(ip, ips, svc)

    def test_lore_is_a_copy_and_holds_no_secret(self):
        a = estate.lore()
        text = json.dumps(a)
        for svc in estate.SERVICES:
            self.assertNotIn(estate.credential(svc)[1], text)
        self.assertNotIn(estate.ELASTIC_API_KEY, text)
        a["hosts"][0]["ip"] = "changed"
        self.assertNotEqual(estate.lore()["hosts"][0]["ip"], "changed")
        self.assertIn("story", a)

    def test_the_hosts_table_matches_the_roster(self):
        got = estate.rows("ops", "hosts", 0, 100)
        self.assertEqual([r[1] for r in got], [h["name"] for h in estate.HOSTS])


class RedisKeys(unittest.TestCase):
    def test_shape_and_bounds(self):
        keys = estate.redis_keys()
        self.assertGreater(len(keys), 40)
        self.assertLess(len(keys), 200)
        self.assertEqual(len({k for k, _t, _v in keys}), len(keys))
        for key, typ, val in keys:
            self.assertIn(typ, ("string", "hash", "list"))
            self.assertIsInstance(val, {"string": str, "hash": dict, "list": list}[typ])

    def test_a_caller_cannot_change_the_keyspace(self):
        a = estate.redis_keys()
        a.clear()
        self.assertTrue(estate.redis_keys())

    def test_the_config_keys_hold_the_next_logins(self):
        d = {k: v for k, _t, v in estate.redis_keys()}
        self.assertEqual(d["cfg:search:api_key"], estate.ELASTIC_API_KEY)
        self.assertIn(estate.credential("mongo")[1], d["cfg:docstore:uri"])


if __name__ == "__main__":
    unittest.main()
