"""Check a config file before the service is started with it.

    python -m uninvited --check -c /etc/uninvited/config.yaml

Exit status 0 means the file will load and every decoy can bind. Errors are things
that would stop the service or silently turn a feature off (a stray space that breaks
the YAML, a key that is misspelt and so ignored, two decoys on one port). Warnings are
legal but probably not what you meant (the dashboard bound to a public address, the
documentation address still in `hide`).

It reads the file and the local filesystem only. It opens no sockets, so it is safe to
run while the service is running.
"""
from __future__ import annotations

import difflib
import ipaddress
import os
import re
from pathlib import Path
from typing import Any

import yaml

from . import enip, modbus, personas, s7
from .core import PROTO_CAPS
from .identity import Identity

TOP_KEYS = {
    "listen_ip", "database", "ssh_host_key", "retention_days", "max_connections",
    "feed_size", "board_size", "dashboard", "feed", "geoip", "site", "services", "classify", "demo",
    "spotlight", "shell", "artifacts", "feeds",
}
NESTED_KEYS = {
    "dashboard": {"host", "port", "hide", "own_networks"},
    "feed": {"exclude", "state"},
    "geoip": {"city_db", "asn_db"},
    "site": {"title", "tagline", "about", "url", "security_contact", "csp", "owner", "owner_title", "owner_url",
             "mask_passwords", "sensor", "origin"},
    "classify": {"rdns", "tor"},
    "spotlight": {"enabled", "id", "name", "cve", "summary", "disclosed", "until", "exploits", "refs"},
    "shell": {"record", "reply_delay_ms"},
    "artifacts": {"max_bytes", "max_rows"},
    # The optional detection files under /feed/detections/ (detections.options). Not to be confused with `feed`.
    "feeds": {"detections", "detections_min_sources", "detections_days"},
}
SHELL_RECORD_KEYS = {"repeat_keep", "per_minute", "per_hour"}


def _count_problems(name: str, value: Any, high: int) -> list[str]:
    """A setting that must be a whole number from 0 to `high`."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= high:
        return [f"{name} must be a whole number from 0 to {high}"]
    return []


def _shell_problems(raw: dict) -> list[str]:
    """shell.record.* (what is stored of typed commands; 0 turns a limit off), shell.reply_delay_ms (a
    pause before each Telnet reply, at most 2000) and artifacts.* (files a pretend shell saw written)."""
    out: list[str] = []
    shell = raw.get("shell") if isinstance(raw.get("shell"), dict) else {}
    record = shell.get("record")
    if record is not None and not isinstance(record, dict):
        out.append("'shell.record' must be a block of settings")
    for key, value in (record.items() if isinstance(record, dict) else ()):
        if key not in SHELL_RECORD_KEYS:
            out.append(f"unknown setting 'shell.record.{key}'{_hint(str(key), SHELL_RECORD_KEYS)}. It would be ignored.")
        else:
            out += _count_problems(f"shell.record.{key}", value, 10 ** 9)
    if "reply_delay_ms" in shell:
        out += _count_problems("shell.reply_delay_ms", shell["reply_delay_ms"], 2000)
    arts = raw.get("artifacts") if isinstance(raw.get("artifacts"), dict) else {}
    if "max_bytes" in arts:
        out += _count_problems("artifacts.max_bytes", arts["max_bytes"], 16 * 1024 * 1024)
    if "max_rows" in arts:
        out += _count_problems("artifacts.max_rows", arts["max_rows"], 10 ** 7)
        if arts["max_rows"] == 0:
            out.append("artifacts.max_rows must be at least 1 (set artifacts.max_bytes: 0 to keep no bytes)")
    return out

def _feeds_problems(raw: dict) -> list[str]:
    """feeds.detections (true or false) and its two numbers, with the limits detections.options applies."""
    out: list[str] = []
    feeds = raw.get("feeds") if isinstance(raw.get("feeds"), dict) else {}
    if "detections" in feeds and not isinstance(feeds["detections"], bool):
        out.append("feeds.detections must be true or false")
    for key, low, high in (("detections_min_sources", 2, 1000), ("detections_days", 1, 90)):
        if key in feeds:
            value = feeds[key]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                out.append(f"feeds.{key} must be a whole number from {low} to {high}")
    return out


SERVICE_KEYS = {"proto", "port", "enabled", "banner", "udp", "identity", "service", "model",
                "address", "server", "name", "flavor", "tls", "cert_dir", "requirepass", "auth", "version",
                "rich", "smb1", "users", "bait", "accept", "logins", "estate", "reply_delay_ms",
                # Read by one decoy each: shell (SSH, TNET, FTP: false refuses every login), nla (RDP),
                # all_sysadmin (MSSQL).
                "shell", "nla", "all_sysadmin"}
SERVICE_KINDS = {"CAM": {"web", "rtsp"}, "ROUTER": {"web", "tr069"},
                 "CLOUD": {"docker", "kube", "k8s", "kubelet", "metadata", "imds", "jenkins", "ci", "gitea", "git", "gitlab"},
                 "PORTAL": {"auto", *["fortigate", "pulse", "citrix", "sonicwall", "globalprotect", "owa", "confluence", "wordpress", "phpmyadmin", "grafana", "tomcat", "qnap", "synology", "roundcube", "forti", "fortios", "ivanti", "dana", "netscaler", "adc", "sma", "gp", "panos", "exchange", "ecp", "wp", "pma", "nas", "dsm", "webmail"]}}
FLAVORS = {"LLM": {"ollama", "llamacpp", "vllm"}}


SENSOR_KEYS = {"label", "lat", "lon"}


def _origin_problems(origin) -> list[str]:
    """site.origin, the point the /live map draws its arcs to: {lat, lng}, coarse, the decoy server's
    region. Optional; false or unset draws no arcs. app.site_origin reads it."""
    if origin is None or origin is False:
        return []
    if not isinstance(origin, dict):
        return ["site.origin must be a block with lat and lng, or false"]
    out = [f"unknown setting 'site.origin.{k}'. It would be ignored." for k in origin if k not in ("lat", "lng")]
    for key, top in (("lat", 90), ("lng", 180)):
        v = origin.get(key)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or not -top <= v <= top:
            out.append(f"site.origin.{key} must be a number from {-top} to {top}, not {v!r}")
    return out


def _sensor_problems(sensor) -> list[str]:
    """site.sensor, the decoy server's city for the home globe: {label, lat, lon}, all three or none.
    Optional; the globe draws no sensor mark and no arcs without it. pages_home.sensor_of reads it."""
    if sensor is None:
        return []
    if not isinstance(sensor, dict):
        return ["site.sensor must be a block with label, lat and lon"]
    out = [f"unknown setting 'site.sensor.{k}'{_hint(str(k), SENSOR_KEYS)}. It would be ignored."
           for k in sensor if k not in SENSOR_KEYS]
    missing = sorted(SENSOR_KEYS - set(sensor))
    if missing:
        out.append(f"site.sensor needs {', '.join(missing)}; without all three the globe draws no sensor")
    label = sensor.get("label")
    if "label" in sensor:
        from .pages_home import SENSOR_LABEL_MAX, _SENSOR_LABEL
        if not isinstance(label, str) or not _SENSOR_LABEL.fullmatch(label.strip() or "\x00") \
                or len(label.strip()) > SENSOR_LABEL_MAX:
            out.append(f"site.sensor.label must be a city or region in plain words, at most "
                       f"{SENSOR_LABEL_MAX} characters, not {label!r}")
    for key, top in (("lat", 90), ("lon", 180)):
        if key not in sensor:
            continue
        v = sensor[key]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or not -top <= v <= top:
            out.append(f"site.sensor.{key} must be a number from {-top} to {top}, not {v!r}")
    return out


def _shipped_identity(proto: str, svc: dict) -> list[str]:
    """The settings of an enabled decoy that still hold the made-up identity this code ships with.
    Those values are public, so they work as a search term for every sensor that keeps them."""
    ident = svc.get("identity") if isinstance(svc.get("identity"), dict) else {}
    shipped = {
        "MODBUS": {"identity.vendor": (ident.get("vendor"), modbus.Identity.vendor),
                   "identity.product": (ident.get("product"), modbus.Identity.product)},
        "S7": {"identity.serial": (ident.get("serial"), s7.Identity.serial),
               "identity.plant": (ident.get("plant"), s7.Identity.plant)},
        "ENIP": {"identity.serial": (ident.get("serial"), enip.Identity.serial)},
        "CAM": {"model": (svc.get("model"), personas.CAM_MODEL)},
        "ROUTER": {"model": (svc.get("model"), personas.ROUTER_MODEL)},
    }.get(proto, {})
    if proto == "ROUTER" and svc.get("service") == "tr069":
        return []                                   # that port shows no model
    return [key for key, (value, default) in shipped.items() if value is None or value == default]


def _hint(word: str, choices: set[str]) -> str:
    close = difflib.get_close_matches(word, sorted(choices), n=1, cutoff=0.6)
    return f" (did you mean '{close[0]}'?)" if close else ""


def _is_port(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _is_address(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def check_file(path: str | os.PathLike) -> tuple[list[str], list[str], dict | None]:
    """-> (errors, warnings, the parsed mapping or None if it could not be read)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return [f"cannot read {path}: {exc.strerror or exc}"], [], None
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        problem = getattr(exc, "problem", None) or str(exc)
        lines = text.splitlines()
        shown = ""
        if mark and mark.line < len(lines):
            shown = f"\n    {lines[mark.line]!r}"
        return [f"the YAML does not parse{where}: {problem}{shown}"], [], None
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        return ["the file must be a mapping of settings, not a list or a single value"], [], None
    errors, warnings = check(raw)
    return errors, warnings, raw


def check(raw: dict) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warn: list[str] = []

    for key in raw:
        if key not in TOP_KEYS:
            errors.append(f"unknown setting '{key}'{_hint(str(key), TOP_KEYS)}. "
                          "It would be ignored.")
    for section, allowed in NESTED_KEYS.items():
        block = raw.get(section)
        if block is None:
            continue
        if not isinstance(block, dict):
            errors.append(f"'{section}' must be a block of settings")
            continue
        for key in block:
            if key not in allowed:
                errors.append(f"unknown setting '{section}.{key}'{_hint(str(key), allowed)}. "
                              "It would be ignored.")

    errors += _shell_problems(raw)
    errors += _feeds_problems(raw)

    if "listen_ip" in raw and not _is_address(raw["listen_ip"]):
        errors.append(f"listen_ip '{raw['listen_ip']}' is not an IP address")
    if not isinstance(raw.get("demo", False), bool):
        errors.append("demo must be true or false")
    site_block = raw.get("site") if isinstance(raw.get("site"), dict) else {}
    if not isinstance(site_block.get("mask_passwords", False), bool):
        errors.append("site.mask_passwords must be true or false")
    for key in ("retention_days", "max_connections", "feed_size", "board_size"):
        value = raw.get(key)
        if value is not None and (not isinstance(value, int) or isinstance(value, bool) or value < 0):
            errors.append(f"{key} must be a whole number, not {value!r}")

    dash = raw.get("dashboard") if isinstance(raw.get("dashboard"), dict) else {}
    own = dash.get("own_networks")
    if own is not None and not isinstance(own, list):
        errors.append("dashboard.own_networks must be a list of networks, such as 10.1.2.0/24")
    for item in own if isinstance(own, list) else []:
        try:
            ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            errors.append(f"dashboard.own_networks: '{item}' is not a network")
    host = dash.get("host", "127.0.0.1")
    if not _is_address(host):
        errors.append(f"dashboard.host '{host}' is not an IP address")
    elif not ipaddress.ip_address(str(host)).is_loopback:
        warn.append(f"dashboard.host is {host}, not loopback. Every captured credential on the "
                    "dashboard is then visible to whatever can reach that address.")
    dash_port = dash.get("port", 8080)
    if not _is_port(dash_port):
        errors.append(f"dashboard.port must be 1 to 65535, not {dash_port!r}")
    hide = dash.get("hide") or []
    if not isinstance(hide, list):
        errors.append("dashboard.hide must be a list of addresses")
    else:
        for entry in hide:
            if not _is_address(entry):
                errors.append(f"dashboard.hide entry {entry!r} is not an IP address")
            elif str(entry).startswith(("203.0.113.", "198.51.100.", "192.0.2.")):
                warn.append(f"dashboard.hide holds {entry}, a documentation address. Put your own "
                            "public address there or it is not hidden.")

    feed = raw.get("feed") if isinstance(raw.get("feed"), dict) else {}
    exclude = feed.get("exclude") or []
    if not isinstance(exclude, list):
        errors.append("feed.exclude must be a list of addresses or networks")
    else:
        for entry in exclude:
            try:
                ipaddress.ip_network(str(entry).strip(), strict=False)
            except ValueError:
                errors.append(f"feed.exclude entry {entry!r} is not an address or network")

    spot = raw.get("spotlight") if isinstance(raw.get("spotlight"), dict) else {}
    if not isinstance(spot.get("enabled", True), bool):
        errors.append("spotlight.enabled must be true or false")
    for key in ("disclosed", "until"):
        value = str(spot.get(key) or "")
        if value and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            errors.append(f"spotlight.{key} must be a date written 2026-12-08, not {value!r}")
    for key in ("exploits", "refs"):
        value = spot.get(key)
        if value is not None and (not isinstance(value, list) or not all(isinstance(v, str) for v in value)):
            errors.append(f"spotlight.{key} must be a list of text values")
    for ref in spot.get("refs") or []:
        if isinstance(ref, str) and not ref.startswith("https://"):
            errors.append(f"spotlight.refs entry {ref!r} must start with https://")

    site = raw.get("site") if isinstance(raw.get("site"), dict) else {}
    if site.get("csp") not in (None, "report", "enforce"):
        errors.append(f"site.csp must be 'report' or 'enforce', not {site.get('csp')!r}")
    contact = site.get("security_contact")
    if contact is not None and not str(contact).startswith(("https://", "mailto:")):
        errors.append("site.security_contact must start with https:// or mailto:")
    if site.get("url") in (None, "example.org"):
        warn.append("site.url is not set, so the page, the feeds, robots.txt and the sitemap say example.org")
    errors += Identity.from_site(site).problems()
    errors += _sensor_problems(site.get("sensor"))
    errors += _origin_problems(site.get("origin"))

    services = raw.get("services")
    if services is None:
        warn.append("no services are configured, so nothing will listen")
        services = []
    if not isinstance(services, list):
        errors.append("services must be a list")
        services = []
    taken: dict[tuple[str, int], str] = {}
    enabled = 0
    # A sensor that only listens on this machine cannot be found from outside, whatever it says it is.
    public = str(raw.get("listen_ip", "0.0.0.0")) not in ("127.0.0.1", "::1", "localhost")
    for n, svc in enumerate(services, 1):
        label = f"service {n}"
        if not isinstance(svc, dict):
            errors.append(f"{label} must be a block with proto and port")
            continue
        proto = str(svc.get("proto", "")).upper()
        label = f"service {n} ({proto or '?'})"
        if proto not in PROTO_CAPS:
            errors.append(f"{label}: unknown proto '{svc.get('proto')}'"
                          f"{_hint(proto, set(PROTO_CAPS))}. Known: {', '.join(sorted(PROTO_CAPS))}")
            continue
        for key in svc:
            if key not in SERVICE_KEYS:
                errors.append(f"{label}: unknown setting '{key}'{_hint(str(key), SERVICE_KEYS)}")
        if "reply_delay_ms" in svc:
            # A pause before each reply of this service's pretend shell (Telnet reads it); shell.reply_delay_ms is the default.
            errors += _count_problems(f"{label}: reply_delay_ms", svc["reply_delay_ms"], 2000)
        port = svc.get("port")
        if not _is_port(port):
            errors.append(f"{label}: port must be 1 to 65535, not {port!r}")
            continue
        flag = svc.get("enabled", True)
        if not isinstance(flag, bool):
            errors.append(f"{label}: enabled must be true or false, not {flag!r}")
            continue
        kind = svc.get("service")
        if proto in SERVICE_KINDS and kind is not None and kind not in SERVICE_KINDS[proto]:
            errors.append(f"{label}: service must be one of {', '.join(sorted(SERVICE_KINDS[proto]))}")
        flavor = svc.get("flavor")
        if flavor is not None and (proto not in FLAVORS or str(flavor).lower() not in FLAVORS[proto]):
            errors.append(f"{label}: flavor must be one of {', '.join(sorted(FLAVORS.get(proto, {'none for this proto'})))}")
        if not flag:
            continue
        enabled += 1
        if port < 1024:
            warn.append(f"{label}: port {port} is a privileged port, which the unprivileged service "
                        "user cannot bind. Listen on a high port and forward to it at the gateway.")
        kept = _shipped_identity(proto, svc) if public else []
        if kept:
            warn.append(f"{label}: {' and '.join(kept)} still {'hold' if len(kept) > 1 else 'holds'} the made-up identity "
                        "this code ships with. It is public, so anyone can search for it and find this sensor: "
                        "set your own.")
        transports = ["tcp"] + (["udp"] if proto == "SIP" and svc.get("udp", True) else [])
        for transport in transports:
            if (transport, port) in taken:
                errors.append(f"{label}: port {port}/{transport} is already used by {taken[(transport, port)]}")
            taken[(transport, port)] = label
    if _is_port(dash_port) and ("tcp", dash_port) in taken:
        errors.append(f"dashboard.port {dash_port} is also used by {taken[('tcp', dash_port)]}")
    if services and not enabled:
        warn.append("every service is disabled, so nothing will listen")

    for key in ("city_db", "asn_db"):
        db = (raw.get("geoip") or {}).get(key) if isinstance(raw.get("geoip"), dict) else None
        if db and not os.path.exists(db):
            warn.append(f"geoip.{key} {db} does not exist here, so locations will show as unknown")
    for key in ("database", "ssh_host_key"):
        target = raw.get(key)
        if target:
            folder = os.path.dirname(os.path.abspath(str(target)))
            if os.path.isdir(folder) and not os.access(folder, os.W_OK):
                warn.append(f"{key}: this user cannot write to {folder} "
                            "(fine if you are checking as someone other than the service user)")
    return errors, warn


def report(path: str | os.PathLike) -> int:
    """Print the findings and return the exit status."""
    errors, warnings, raw = check_file(path)
    for message in errors:
        print(f"ERROR   {message}")
    for message in warnings:
        print(f"warning {message}")
    if errors:
        print(f"{path}: {len(errors)} error(s). The service would not start cleanly with this file.")
        return 1
    count = sum(1 for s in (raw or {}).get("services") or []
                if isinstance(s, dict) and s.get("enabled", True))
    print(f"{path}: OK, {count} service(s) enabled" + (f", {len(warnings)} warning(s)" if warnings else ""))
    return 0
