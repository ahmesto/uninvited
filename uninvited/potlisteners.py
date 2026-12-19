"""The sockets for the four protocol decoys: SMB, SIP (TCP and UDP), VNC and MQTT.

The decoys themselves (smbpot.py, sippot.py, vncpot.py, mqttpot.py) are pure: bytes in, bytes out. This module
is the thin part that reads a socket, hands the bytes to a session and writes back what it says. It follows the
contract in listeners.py: read a bounded amount, emit one knock for the connection, hang up. A connection that
sent nothing is left for the base class to record as a port scan.

Register them in __main__.py after LISTENERS is imported:

    from .potlisteners import LISTENERS as POT_LISTENERS, SipPotUdpProtocol
    LISTENERS.update(POT_LISTENERS)           # SMB and SIP now use the richer decoys; VNC and MQTT are new
    ... SipPotUdpProtocol(emit, port) in place of SipUdpProtocol(emit, port)
"""
from __future__ import annotations

import asyncio
from typing import Any

from . import mqttpot, payload, sippot, smbpot, vncpot
from .core import Knock, carry_artifacts
from .listeners import CONN_TIMEOUT, Listener, SipUdpProtocol


async def emit_record(listener: Listener, rec: dict[str, Any], got_data: bool, ip: str, port: int) -> None:
    """One knock out of a finished session. A silent connection emits nothing: the base class records it as a scan."""
    if not got_data:
        return
    knock = listener.knock(ip, port, username=rec["username"], password=rec["password"], lines=rec["lines"],
                           detail=rec["detail"], raw=rec["raw"])
    if rec["raw"]:
        knock.raw_sig = payload.signature(listener.proto, rec["exploit"] or "", rec["raw"])
    knock.droppers = list(rec["droppers"])
    carry_artifacts(knock, rec)
    await listener.emit(knock)


async def pump(listener: Listener, lines, writer, session, step_timeout: float = CONN_TIMEOUT) -> None:
    """Feed a session what arrives until it closes, the client leaves or it stalls. The session's reply is
    written as soon as it has one. Nothing else happens here."""
    reader = lines.reader
    while not session.closed:
        data = await asyncio.wait_for(reader.read(65536), step_timeout)
        if not data:
            break
        out = session.feed(data)
        if out:
            await listener.send(writer, out)


class SmbPotListener(Listener):
    """Windows file sharing on 445. Config: smb1 (default true) keeps SMB1 on, as an unpatched server would."""

    proto = "SMB"
    max_seconds = 60

    async def converse(self, lines, writer, ip, port):
        session = smbpot.SmbSession(ip, smb1=bool(self.cfg.get("smb1", True)))
        try:
            await pump(self, lines, writer, session)
        finally:
            await emit_record(self, session.record(), bool(session.total), ip, port)


class VncPotListener(Listener):
    """Remote desktop on 5900. Config: auth, "vnc" (a password that never works, default) or "none" (an open desktop)."""

    proto = "VNC"
    max_seconds = 120

    async def converse(self, lines, writer, ip, port):
        session = vncpot.VncSession(ip, auth=str(self.cfg.get("auth", "vnc")))
        await self.send(writer, session.greeting())
        try:
            await pump(self, lines, writer, session)
        finally:
            await emit_record(self, session.record(), bool(session.total), ip, port)


class MqttPotListener(Listener):
    """A message broker on 1883. Config: auth ("open" default, "creds" or "closed"), users (name: password for
    "creds"), bait (default true: the retained gateway config that holds a planted login)."""

    proto = "MQTT"
    max_seconds = 120

    async def converse(self, lines, writer, ip, port):
        session = mqttpot.MqttSession(ip, auth=str(self.cfg.get("auth", "open")), users=dict(self.cfg.get("users") or {}),
                                      bait=bool(self.cfg.get("bait", True)))
        try:
            await pump(self, lines, writer, session)
        finally:
            await emit_record(self, session.record(), bool(session.total), ip, port)


class SipPotListener(Listener):
    """A phone system on 5060 over TCP. The UDP side is SipPotUdpProtocol."""

    proto = "SIP"
    max_seconds = 60

    async def converse(self, lines, writer, ip, port):
        session = sippot.SipSession(ip)
        try:
            await pump(self, lines, writer, session)
        finally:
            await emit_record(self, session.record(), bool(session.total), ip, port)


class SipPotUdpProtocol(SipUdpProtocol):
    """SIP over UDP with the same limits as SipUdpProtocol (a per-source and a per-port budget, and no reply as
    large as the datagram that asked), answering from sippot instead of a flat refusal."""

    def datagram_received(self, data: bytes, addr):
        if not self.admit(addr[0]):
            return
        if len(data) > sippot.MAX_MSG:
            self.ledger.drop("datagram_truncated", "SIP")
        reply, rec = sippot.respond(data[:sippot.MAX_MSG], addr[0], "udp")
        knock = Knock(proto="SIP", ip=addr[0], port=addr[1], username=rec["username"], lines=rec["lines"],
                      detail=rec["detail"])
        self.record(knock)
        if reply and self.transport is not None and len(reply) < len(data):
            self.transport.sendto(reply, addr)


LISTENERS: dict[str, type[Listener]] = {
    "SMB": SmbPotListener,
    "SIP": SipPotListener,
    "VNC": VncPotListener,
    "MQTT": MqttPotListener,
}

# Imported first (a test, say)? Then listeners.py could not take these two at its end, so it is done here.
from . import listeners as _listeners  # noqa: E402

_listeners.LISTENERS.setdefault("VNC", VncPotListener)
_listeners.LISTENERS.setdefault("MQTT", MqttPotListener)
