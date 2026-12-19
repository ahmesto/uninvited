"""uninvited entrypoint: python -m uninvited --config config.yaml, or --demo to try it."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib.util
import logging
import os
import signal
import socket
import sys
import threading
import time

import uvicorn

from . import honeytrap, intel
from .app import Hub, build_app
from .classify import Classifier, is_mirai_pair
from .core import (LEDGER, Knock, Ledger, ShellGate, apply_runtime, is_shell_event, load_config, shipped,
                   strip_artifact_bytes)
from .feeds import REFRESH_SECONDS, FeedCache
from .identity import Identity
from .geo import Geo
from .listeners import LISTENERS, SipUdpProtocol
from .potlisteners import LISTENERS as RICH_LISTENERS, SipPotUdpProtocol
from .ssh_pot import SshPot
from .store import Store

log = logging.getLogger("uninvited")
PRUNE_FIRST_DELAY = 600   # seconds after start before the first prune (then every 6 hours)
LEDGER_SECONDS = 5        # how often the decoys' ledger (drops, sessions) is written when no knock does it


def make_emit(store, geo, classifier, hub, hidden=frozenset(), loop=None, gate: ShellGate | None = None,
              ledger: Ledger | None = None):
    """The one funnel every listener's events go through: enrich, classify, persist, broadcast.

    A typed shell command first passes the gate (core.ShellGate). One over its limits was answered like
    any other, but is counted (Store.collapse) rather than stored, and goes no further. Whatever the
    decoys left in the ledger (drops, session rows) is written on the way. An error is raised to the
    caller, which counts the event as a drop and logs it (Listener._deliver, SshPot._emitted)."""
    ledger = LEDGER if ledger is None else ledger

    def write(knock: Knock):
        if ledger.pending:
            store.flush(ledger)
        return store.record(knock)

    def leave_out(knock: Knock, why: str) -> None:
        if ledger.pending:
            store.flush(ledger)
        store.collapse(knock, why)

    async def emit(knock: Knock) -> None:
        """Enrich, classify, persist, broadcast. One funnel for every listener."""
        running = loop or asyncio.get_running_loop()
        strip_artifact_bytes(knock)       # file bytes belong in knock.artifacts; the detail is written as JSON
        if gate is not None and is_shell_event(knock):
            honeytrap.mark(knock)         # a line that reuses planted bait is always kept; mark it before the gate looks
            keep, why = gate.decide(knock)
            if not keep:
                await running.run_in_executor(None, leave_out, knock, why)
                return
        for key, value in (geo.nowhere() if knock.ip in hidden else geo.lookup(knock.ip)).items():
            setattr(knock, key, value)
        verdict = await classifier.classify(knock.ip)
        if (verdict["kind"] == "research" and not verdict["confirmed"]
                and intel.is_attack_event(knock.password, knock.detail)):
            # Believed on the strength of a name it could not confirm, and it has
            # just tried a password or an exploit. A research scanner does not.
            classifier.demote(knock.ip)
            knock.demoted = True
            verdict = {"kind": "attack", "label": None, "rdns": verdict["rdns"]}
        knock.kind = verdict["kind"]
        knock.label = verdict["label"]
        knock.rdns = verdict["rdns"]
        knock.mirai = is_mirai_pair(knock.username, knock.password)
        stats = await running.run_in_executor(None, write, knock)
        log.info(
            "%-4s %-15s %-2s %-8s %s",
            knock.proto, knock.ip, knock.iso, knock.kind,
            knock.label or (knock.username or "")[:24],
        )
        await hub.publish(knock, stats)

    return emit


async def run(config_path: str) -> None:
    cfg = load_config(config_path)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)-14s %(message)s",
    )

    store = Store(cfg["database"])
    # Planted values are made per visitor from this install's own secret (kept in the store, never logged).
    honeytrap.arm(store.install_secret(), store)
    geo = Geo(cfg["geoip"].get("city_db", ""), cfg["geoip"].get("asn_db", ""))
    # The operator's own connection is shown as "this server" and never gets a place.
    hidden = frozenset(str(a).strip() for a in ((cfg["dashboard"] or {}).get("hide") or []))
    if store.forget_places(hidden):
        log.info("cleared the stored place of the hidden addresses")
    cls_cfg = cfg.get("classify") or {}
    classifier = Classifier(
        enable_rdns=cls_cfg.get("rdns", True),
        enable_tor=cls_cfg.get("tor", True),
    )
    hub = Hub(cfg, store)
    loop = asyncio.get_running_loop()

    apply_runtime(cfg)
    store.configure(cfg)
    emit = make_emit(store, geo, classifier, hub, hidden, loop, ShellGate.from_cfg(cfg))

    limiter = asyncio.Semaphore(cfg["max_connections"])
    listeners = []
    ssh_pots = []
    udp_transports = []

    for svc in cfg.services:
        proto, port = svc["proto"], int(svc["port"])
        if proto == "SSH":
            pot = SshPot(
                cfg["listen_ip"], port, cfg["ssh_host_key"],
                svc.get("banner", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
                emit, loop, cfg["max_connections"], bool(svc.get("shell", True)),
            )
            pot.start()
            ssh_pots.append(pot)
            continue

        # `rich: true` on an SMB or SIP entry switches to the fuller decoy (smbpot.py, sippot.py); the plain one stays the default.
        cls = RICH_LISTENERS[proto] if svc.get("rich") and proto in RICH_LISTENERS else LISTENERS[proto]
        listener = cls(svc, emit, limiter)
        try:
            await listener.start(cfg["listen_ip"])
        except OSError as exc:
            # One port that is taken must not take the other decoys, or the dashboard,
            # down with it. Say so loudly and carry on.
            log.error("cannot listen for %s on %s:%d (%s). That service is OFF until the "
                      "port is free and the service is restarted.", proto, cfg["listen_ip"], port, exc)
            continue
        listeners.append(listener)

        if proto == "SIP" and svc.get("udp", True):
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda port=port, svc=svc: (SipPotUdpProtocol if svc.get("rich") else SipUdpProtocol)(emit, port),
                    local_addr=(cfg["listen_ip"], port),
                )
            except OSError as exc:
                log.error("cannot listen for SIP on %s:%d/udp (%s). UDP is OFF.",
                          cfg["listen_ip"], port, exc)
                continue
            udp_transports.append(transport)
            log.info("SIP  listening on %s:%d/udp", cfg["listen_ip"], port)

    async def pruner() -> None:
        await asyncio.sleep(PRUNE_FIRST_DELAY)   # first pass soon after start, then every 6 hours
        while True:
            try:
                removed = await loop.run_in_executor(
                    None, store.prune, cfg["retention_days"]
                )
                if removed:
                    log.info("pruned %d knocks past the retention window", removed)
            except Exception:
                log.exception("prune failed")
            await asyncio.sleep(6 * 3600)

    async def ledger_writer() -> None:
        # Drops and session rows are written with the next knock; this covers a quiet spell.
        while True:
            await asyncio.sleep(LEDGER_SECONDS)
            if LEDGER.pending:
                try:
                    await loop.run_in_executor(None, store.flush)
                except Exception:
                    log.exception("could not write the ledger")

    async def tor_refresher() -> None:
        await classifier.refresh_tor()
        while True:
            await asyncio.sleep(6 * 3600)
            await classifier.refresh_tor()

    feed_cfg = cfg.get("feed") or {}
    # Who joined and left each list, kept next to the database across restarts.
    state_path = feed_cfg.get("state") or os.path.join(
        os.path.dirname(os.path.abspath(cfg["database"])), "feed_state.json")
    feeds = FeedCache(cfg["database"], feed_cfg.get("exclude", []), state_path, Identity.from_cfg(cfg))

    async def feed_refresher() -> None:
        # Read-only connection, so a slow rebuild never blocks the honeypot.
        while True:
            try:
                await loop.run_in_executor(None, feeds.refresh)
            except Exception:
                log.exception("feed rebuild failed")
            await asyncio.sleep(REFRESH_SECONDS)

    prune_task = asyncio.create_task(pruner())
    tor_task = asyncio.create_task(tor_refresher())
    feed_task = asyncio.create_task(feed_refresher())
    warm_task = asyncio.create_task(hub.keep_warm())
    ledger_task = asyncio.create_task(ledger_writer())

    app = build_app(cfg, store, hub, feeds)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=cfg["dashboard"]["host"],
            port=int(cfg["dashboard"]["port"]),
            log_level="warning",
            access_log=False,
            # The page never sends the server a WebSocket message, so a large one is
            # an attack: uvicorn's default would buffer up to 16 MB per connection.
            ws_max_size=2048,
            limit_concurrency=400,
            timeout_keep_alive=10,
        )
    )

    stopping = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stopping.set)

    log.info(
        "dashboard on http://%s:%s",
        cfg["dashboard"]["host"], cfg["dashboard"]["port"],
    )
    serve_task = asyncio.create_task(server.serve())
    await stopping.wait()

    log.info("shutting down")
    server.should_exit = True
    prune_task.cancel()
    tor_task.cancel()
    feed_task.cancel()
    warm_task.cancel()
    ledger_task.cancel()
    for task in (prune_task, tor_task, feed_task, warm_task, ledger_task):
        with contextlib.suppress(asyncio.CancelledError):
            await task
    with contextlib.suppress(asyncio.TimeoutError):
        await asyncio.wait_for(asyncio.shield(serve_task), 8)
    for transport in udp_transports:
        transport.close()
    await asyncio.gather(*(listener.stop() for listener in listeners), return_exceptions=True)
    for pot in ssh_pots:
        pot.stop()
    geo.close()
    try:
        store.flush()            # sessions that ended and drops counted during the shutdown
    except Exception:
        log.exception("could not write the ledger at shutdown")
    store.close()


def try_it():
    """The knocking tool, loaded from wherever it shipped."""
    spec = importlib.util.spec_from_file_location("uninvited_try_it", shipped("try_it.py", "tools/try_it.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def first_visitors(port: int) -> None:
    """A demo's own visitors (demo: true in the config). Once the dashboard answers, every
    decoy gets one harmless knock from this machine, so the page has something to show."""
    for _ in range(120):
        time.sleep(0.5)
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            break
        except OSError:
            continue
    else:
        return
    answered = try_it().knock("127.0.0.1", say=lambda _line: None)
    log.info("demo: %d decoys answered a test knock. Open http://127.0.0.1:%d/", answered, port)


def main() -> None:
    parser = argparse.ArgumentParser(prog="uninvited")
    parser.add_argument("-c", "--config", default="config.yaml")
    parser.add_argument("--demo", action="store_true",
                        help="try it on this machine with the config that ships for it: every decoy on 127.0.0.1, "
                             "nothing reachable from outside, and one round of harmless test knocks at start")
    parser.add_argument("--knock", action="store_true",
                        help="knock on every decoy of a running demo again, then exit")
    parser.add_argument("--example-config", action="store_true",
                        help="print the commented example config and exit (uninvited --example-config > config.yaml)")
    parser.add_argument("--check", action="store_true",
                        help="check the config file and exit (0 = fine, 1 = errors); "
                             "run it before restarting the service with a changed file")
    args = parser.parse_args()
    if args.knock:
        sys.exit(try_it().main([]))
    if args.example_config:
        sys.stdout.write(shipped("example.yaml", "config.example.yaml").read_text(encoding="utf-8"))
        return
    if args.demo:
        args.config = str(shipped("quickstart.yaml", "config.quickstart.yaml"))
    if args.check:
        from .configcheck import report
        sys.exit(report(args.config))
    if not os.path.isfile(args.config):
        sys.exit(f"No config file at {args.config}. To try it on this machine: uninvited --demo\n"
                 "For a real sensor: uninvited --example-config > config.yaml, edit it, "
                 "then uninvited --config config.yaml")
    cfg = load_config(args.config)
    if cfg.get("demo"):
        threading.Thread(target=first_visitors, args=(int(cfg["dashboard"]["port"]),), daemon=True).start()
    try:
        asyncio.run(run(args.config))
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
