"""The decoy machines, and which protocol reaches which one, in one place (audit M27, B6).

The prototype wrote its protocol-to-machine table five times, each with a different fallback, and
printed "three decoy machines" as a literal. Here there is one table. Every page, payload and count
asks machine_of() and machine_count(), and the shell prompt a page draws comes from prompt_for().

Where the facts live already, they are read rather than repeated:
  - the machine names are the host names the pretend shells answer with (linuxshell.HOST,
    winshell.HOST), so a transcript and a page can never disagree about them;
  - the operating system and the ports come from the invented estate (estate.HOSTS);
  - the Linux prompt is built the way linuxshell.Session.prompt() builds it, from the session's own
    login user passed through linuxshell.shell_user().

A machine is something a visitor can log in to or type commands on. A protocol that never reaches one
(the database, camera, router and industrial decoys, the generic web decoy, the mail relay) maps to
None, explicitly: no fallback machine.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from collections.abc import Iterable

from . import estate, linuxshell, winshell


@dataclass(frozen=True)
class Door:
    proto: str      # the protocol code in the config and the knocks table
    port: int       # the port the estate gives this service on the machine
    role: str       # "shell": commands are recorded; "files": a file session; "login": a login screen only


@dataclass(frozen=True)
class Machine:
    id: str          # stable, lower case: goes in payloads and data attributes
    label: str       # what the machine calls itself in its own shell
    kind: str        # "linux" or "windows"
    os: str          # from the estate
    fqdn: str        # from the estate (an invented .local name)
    estate_host: str  # the estate.HOSTS name this machine is
    doors: tuple[Door, ...]
    timing: str      # how precisely a transcript's times were recorded, as the code records them

    @property
    def protocols(self) -> tuple[str, ...]:
        return tuple(d.proto for d in self.doors)

    def public(self) -> dict[str, Any]:
        """What a payload carries about the machine. No address."""
        return {"id": self.id, "label": self.label, "kind": self.kind, "os": self.os,
                "protocols": list(self.protocols), "timing": self.timing}


_HOSTS = {h["name"]: h for h in estate.HOSTS}


def _from_estate(name: str, **kw: Any) -> Machine:
    h = _HOSTS[name]
    return Machine(os=h["os"], fqdn=h["fqdn"], estate_host=name, **kw)


MACHINES: dict[str, Machine] = {m.id: m for m in (
    _from_estate(
        "mail", id="mail", label=linuxshell.HOST, kind="linux",
        doors=(Door("SSH", 22, "shell"), Door("TNET", 23, "shell"), Door("FTP", 21, "files")),
        timing="Each command is stored as its own event, with a time to the second. Over Telnet this door answers "
               "as a small embedded device (an IP camera, a router or a NAS), one per address per day."),
    _from_estate(
        "web04", id="srv-web04", label=winshell.HOST, kind="windows",
        doors=(Door("IIS", 80, "shell"), Door("RDP", 3389, "login")),
        timing="Each web request is stored as one event, with a time to the second; the commands inside "
               "one request share that time."),
)}

# protocol -> machine id. Built from the doors, so there is no second table to drift.
BY_PROTO: dict[str, str] = {d.proto: m.id for m in MACHINES.values() for d in m.doors}

# The modules that write shell lines ({"cmd", "out"} steps in detail.shell), and the protocol each
# writes them under. tests/test_machines.py greps the package for such writers and fails on one that
# is not listed here, or whose protocol has no machine.
SHELL_WRITERS: dict[str, str] = {
    "listeners.py": "TNET",     # TelnetListener.command_knock
    "ssh_pot.py": "SSH",        # the SSH shell and exec channel
    "personas.py": "IIS",       # personas.iis, served by listeners.IisListener
}


def machine_of(proto: str | None) -> str | None:
    """The machine id a protocol reaches, or None when it reaches no machine."""
    return BY_PROTO.get(str(proto or "").upper())


def machine(mid: str | None) -> Machine | None:
    return MACHINES.get(mid or "")


def label_of(proto: str | None) -> str | None:
    m = MACHINES.get(machine_of(proto) or "")
    return m.label if m else None


def tag(proto: str | None) -> dict[str, str | None]:
    """The two fields every event payload carries: {"machine": id or None, "machine_label": label or None}."""
    mid = machine_of(proto)
    return {"machine": mid, "machine_label": MACHINES[mid].label if mid else None}


# The small devices the Telnet door answers as (linuxshell.persona_for picks one per address per day). A
# shell step records which one answered ("persona") and the prompt it really printed ("prompt").
DEVICE_OS = "embedded Linux"
_DEVICES = {p.name: p for p in linuxshell.EMBEDDED}


def is_device_step(step: Any) -> bool:
    """Whether a recorded shell step was answered by one of the embedded devices."""
    return isinstance(step, dict) and str(step.get("persona") or "") in _DEVICES


def device_of(steps: Iterable[Any]) -> dict[str, Any] | None:
    """The device a session's lines were really answered by, from what its events recorded:
    {"persona", "label" (the device's own host name), "os", "prompt" (the first prompt it printed)}.
    None for the Ubuntu machine and for rows written before the persona was recorded, which keep the
    machine table's label and prompt."""
    steps = [s for s in steps if isinstance(s, dict)]
    first = next((s for s in steps if s.get("persona")), None)
    if first is None or not is_device_step(first):
        return None
    p = _DEVICES[str(first["persona"])]
    prompt = next((str(s["prompt"])[:60] for s in steps if is_device_step(s) and s.get("prompt")), None)
    return {"persona": p.name, "label": p.hostname, "os": DEVICE_OS, "prompt": prompt}


def _protocols(cfg_protocols: Any) -> set[str]:
    protos = getattr(cfg_protocols, "protocols", cfg_protocols)
    return {str(p).upper() for p in (protos or ())}


def enabled(cfg_protocols: Iterable[str] | Any) -> list[Machine]:
    """The machines that at least one enabled service reaches, in table order. Accepts a list of
    protocol codes or a core.Config (its .protocols)."""
    on = _protocols(cfg_protocols)
    return [m for m in MACHINES.values() if on.intersection(m.protocols)]


def machine_count(cfg_protocols: Iterable[str] | Any) -> int:
    """For the Consoles badge ("Consoles, 2 machines") and every "decoy machines" number."""
    return len(enabled(cfg_protocols))


def prompt_for(mach: str | Machine | None, user: str | None) -> str | None:
    """The shell prompt a transcript of this machine starts with, from the session's own login user.

    The one place a prompt is made (audit B6): a session shows the same prompt on every page that
    draws it. Linux: the account the login landed in (linuxshell.shell_user: root for root, admin and
    support), at the home directory, with # for root and $ for anyone else, as linuxshell writes it.
    Windows: the web shell's starting directory; it runs as the application pool whatever the login.
    None when the machine has no shell or the login user is unknown on a machine whose prompt needs it.
    """
    m = mach if isinstance(mach, Machine) else MACHINES.get(mach or "")
    if m is None:
        return None
    if m.kind == "linux":
        if user is None:
            return None
        who = linuxshell.shell_user(str(user))
        return f"{who}@{m.label}:~{'#' if who == 'root' else '$'}"
    if m.kind == "windows":
        return f"{winshell.START_CWD}>"
    return None


def public_table(cfg_protocols: Iterable[str] | Any | None = None) -> list[dict[str, Any]]:
    """Every machine for a page or payload; with cfg_protocols, only those enabled."""
    ms = MACHINES.values() if cfg_protocols is None else enabled(cfg_protocols)
    return [m.public() for m in ms]
