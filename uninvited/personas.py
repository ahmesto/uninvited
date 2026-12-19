"""Device personas for the web decoys: an IP camera, a router and an AI tool server.

Pure functions that turn one parsed HTTP request into one canned reply. No sockets,
no files, nothing executed. Three rules hold for every persona:

  1. Credentials are never accepted. A login always fails, so the decoy never grants
     access, which is what the site tells visitors.
  2. An exploit that works on the real device is answered with the reply the real
     device would give, because the second stage (the command, the download URL) is
     what is worth capturing. The request is only ever logged.
  3. Replies are small and fixed. Nothing here can be made to produce a large answer.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from email.utils import formatdate

from . import nemesiis, winshell

# The model names a decoy uses when the config sets none. They are public with this code, so a
# sensor that keeps them can be found by searching for them (configcheck warns about it).
CAM_MODEL = "IPC-2100"
ROUTER_MODEL = "WR-1200"
IIS_SERVER = "Microsoft-IIS/10.0"

REASONS = {200: "OK", 202: "Accepted", 302: "Found", 401: "Unauthorized", 403: "Forbidden",
           404: "Not Found", 405: "Method Not Allowed", 429: "Too Many Requests",
           500: "Internal Server Error"}

DIGEST_USER = re.compile(r'username="([^"]{0,120})"', re.I)


@dataclass
class HttpRequest:
    target: str                      # the request line, as received, capped
    method: str
    path: str                        # path and query, capped
    headers: dict[str, str]
    body: bytes
    raw: bytes                       # head plus body as received, capped for storage
    user: str | None = None
    password: str | None = None
    auth: str = ""                   # "basic", "digest" or ""
    peer: str = ""                   # the client address, set by the listener; keys a pretend-shell session

    @property
    def route(self) -> str:
        """The path without its query string, lower case."""
        return self.path.split("?", 1)[0].lower()


@dataclass
class Reply:
    status: int = 200
    body: bytes = b""
    content_type: str = "text/html"
    headers: list[tuple[str, str]] = field(default_factory=list)

    def render(self, server: str, now: float | None = None) -> bytes:
        """The reply as bytes. The header set and its order follow the stack the Server banner
        names (see stack_of), and Date is the current UTC time unless `now` (epoch seconds) is given."""
        stack = stack_of(server)
        date = http_date(clock() if now is None else now)
        ct, cl = self.content_type, str(len(self.body))
        extra = [(k, v) for k, v in self.headers]
        if stack == "iis":
            # Cache-Control, Content-Type, Server, other headers, ASP.NET's, Date, Content-Length.
            fw = [(k, v) for k, v in extra if k.lower() in ("x-aspnet-version", "x-powered-by")]
            pre = [(k, v) for k, v in extra if k.lower() == "cache-control"]
            mid = [(k, v) for k, v in extra if (k, v) not in fw and (k, v) not in pre]
            pairs = [*pre, ("Content-Type", ct), ("Server", server), *mid, *fw, ("Date", date),
                     ("Content-Length", cl), ("Connection", "close")]
        elif stack == "uvicorn":
            pairs = [("date", date), ("server", server), ("content-length", cl), ("content-type", ct),
                     *[(k.lower(), v) for k, v in extra], ("connection", "close")]
        elif stack == "mini_httpd":
            # A static file also carries Last-Modified and Accept-Ranges; an error page does not.
            static = [("Last-Modified", MINI_LAST_MODIFIED), ("Accept-Ranges", "bytes")] if self.status == 200 else []
            pairs = [("Server", server), *extra, ("Content-Type", ct), ("Date", date), *static,
                     ("Connection", "close"), ("Content-Length", cl)]
        elif stack == "appweb":
            pairs = [("Date", date), ("Server", server), ("Content-Length", cl), ("Content-Type", ct),
                     ("Connection", "close"), *extra]
        elif stack == "go":
            pairs = [("Content-Type", ct), *extra, ("Date", date), ("Content-Length", cl)]
        elif stack == "gsoap":
            # gSOAP sends no Date header.
            pairs = [("Server", server), ("Content-Type", ct), ("Content-Length", cl),
                     ("Connection", "close"), *extra]
        else:                                           # nginx, and anything unrecognised
            pairs = [("Server", server), ("Date", date), ("Content-Type", ct), ("Content-Length", cl),
                     ("Connection", "close"), *extra]
        head = [f"HTTP/1.1 {self.status} {REASONS.get(self.status, 'OK')}"] + [f"{k}: {v}" for k, v in pairs]
        return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1", "replace") + self.body


# Tests replace this to fix the clock; nothing else should.
clock = time.time
MINI_LAST_MODIFIED = "Tue, 03 Mar 2020 09:12:44 GMT"


def http_date(epoch: float) -> str:
    """RFC 7231 IMF-fixdate, always in GMT."""
    return formatdate(epoch, usegmt=True)


def stack_of(server: str) -> str:
    """Which web server a Server banner claims to be."""
    s = server.lower()
    if not s.strip():
        return "go"                     # a Go net/http server (Ollama) sends no Server header at all
    for key, name in (("microsoft-iis", "iis"), ("uvicorn", "uvicorn"), ("mini_httpd", "mini_httpd"),
                      ("app-webs", "appweb"), ("gsoap", "gsoap")):
        if key in s:
            return name
    return "nginx"


def parse_auth(headers: dict[str, str]) -> tuple[str | None, str | None, str]:
    """(user, password, scheme) from an Authorization header. A Basic login carries
    the password. A Digest login carries only the user name and a hash, so the
    password stays unknown and is not guessed."""
    import base64
    value = headers.get("authorization", "")
    low = value.lower()
    if low.startswith("basic "):
        try:
            decoded = base64.b64decode(value[6:], validate=True).decode("utf-8", "replace")
        except Exception:
            return None, None, "basic"
        user, _, password = decoded.partition(":")
        return user[:120], password[:120], "basic"
    if low.startswith("digest "):
        m = DIGEST_USER.search(value)
        return (m.group(1) if m else None), None, "digest"
    return None, None, ""


def _html(title: str, body: str) -> bytes:
    return (f"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head>"
            f"<body>{body}</body></html>").encode()


def _challenge_digest(realm: str) -> list[tuple[str, str]]:
    nonce = os.urandom(16).hex()
    return [("WWW-Authenticate",
             f'Digest realm="{realm}", qop="auth", nonce="{nonce}", stale="FALSE"')]


def _challenge_basic(realm: str) -> list[tuple[str, str]]:
    return [("WWW-Authenticate", f'Basic realm="{realm}"')]


MINI_DETAIL = {401: "Authorization required for the URL '{path}'.", 403: "File is protected.",
               404: "File not found.", 405: "Method not allowed."}


def _iis_page(status: int, headline: str, detail: str) -> bytes:
    title = f"{status} - {headline}"
    return (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
        '<html xmlns="http://www.w3.org/1999/xhtml"><head><meta http-equiv="Content-Type" content="text/html; '
        f'charset=iso-8859-1" /><title>{title}</title></head><body>'
        '<div id="header"><h1>Server Error</h1></div><div id="content"><div class="content-container"><fieldset>'
        f'<h2>{title}</h2><h3>{detail}</h3></fieldset></div></div></body></html>').encode()


def error_page(status: int, server: str, path: str = "", headers=None) -> Reply:
    """An error reply written the way the stack named in `server` writes it, so the body never
    disagrees with the Server header. Used for 401, 403, 404 and 405."""
    reason = REASONS.get(status, "Error")
    headers = list(headers or [])
    stack = stack_of(server)
    if stack == "uvicorn":
        # FastAPI answers {"detail": ...}; a path under Ollama's own prefixes gets Ollama's plain text.
        if status == 404 and path.lower().startswith(("/api/", "/v1/")):
            return Reply(404, b"404 page not found", "text/plain; charset=utf-8", headers=headers)
        return Reply(status, json.dumps({"detail": reason}, separators=(",", ":")).encode(),
                     "application/json", headers=headers)
    if stack == "mini_httpd":
        detail = MINI_DETAIL.get(status, reason).format(path=re.sub(r"[^\w./~%-]", "", path)[:80] or "/")
        body = (f'<HTML><HEAD><TITLE>{status} {reason}</TITLE></HEAD>\n'
                '<BODY BGCOLOR="#cc9999" TEXT="#000000" LINK="#2020ff" VLINK="#4040cc">\n'
                f'<H4>{status} {reason}</H4>\n{detail}\n<HR>\n'
                f'<ADDRESS><A HREF="http://www.acme.com/software/mini_httpd/">{server}</A></ADDRESS>\n'
                '</BODY></HTML>\n')
        return Reply(status, body.encode(), "text/html", headers=headers)
    if stack == "appweb":
        body = (f"<html><head><title>Document Error: {reason}</title></head>\r\n"
                f"<body><h2>Access Error: {status} -- {reason}</h2></body></html>\r\n")
        return Reply(status, body.encode(), "text/html", headers=headers)
    if stack == "iis":
        iis = {401: ("Unauthorized: Access is denied due to invalid credentials.",
                     "You do not have permission to view this directory or page using the credentials that you supplied."),
               403: ("Forbidden: Access is denied.",
                     "You do not have permission to view this directory or page using the credentials that you supplied."),
               404: ("File or directory not found.",
                     "The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable."),
               405: ("HTTP verb used to access this page is not allowed.",
                     "The page you are looking for cannot be displayed because an invalid method (HTTP verb) was used to attempt access.")}
        head, detail = iis.get(status, (reason, reason))
        return Reply(status, _iis_page(status, head, detail), "text/html", headers=headers)
    if stack == "gsoap":
        return Reply(status, b"", "text/plain", headers=headers)
    body = (f"<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n"
            f"<center><h1>{status} {reason}</h1></center>\r\n<hr><center>{server}</center>\r\n"
            "</body>\r\n</html>\r\n")
    return Reply(status, body.encode(), "text/html", headers=headers)


def not_found(server: str, path: str = "") -> Reply:
    return error_page(404, server, path)


# --------------------------------------------------------------------- camera

HIK_NS = "http://www.hikvision.com/ver20/XMLSchema"


def camera(req: HttpRequest, cfg: dict) -> tuple[Reply, dict]:
    """A network camera web server in the style of the most common vendor. Returns
    the reply and extra fields for the log."""
    model = str(cfg.get("model", CAM_MODEL))[:40]
    cam_server = str(cfg.get("server", "App-webs/"))
    route = req.route

    if req.method == "PUT" and route == "/sdk/weblanguage":
        # The reply a vulnerable camera gives when the injected command ran.
        body = (f'<?xml version="1.0" encoding="UTF-8"?>\n<ResponseStatus version="1.0" xmlns="{HIK_NS}">'
                '<requestURL>/SDK/webLanguage</requestURL><statusCode>1</statusCode>'
                '<statusString>OK</statusString><subStatusCode>ok</subStatusCode></ResponseStatus>')
        return Reply(200, body.encode(), "application/xml"), {"emulated": "hikvision-weblanguage"}

    if route.startswith("/security/users"):
        body = (f'<?xml version="1.0" encoding="UTF-8"?>\n<UserList version="1.0" xmlns="{HIK_NS}">'
                '<User><id>1</id><userName>admin</userName><priority>high</priority>'
                '<userLevel>Administrator</userLevel></User></UserList>')
        return Reply(200, body.encode(), "application/xml"), {"emulated": "hikvision-users"}

    if route in ("/", "/index.html", "/doc/page/login.asp", "/login.asp"):
        page = _html("Network Camera",
                     f'<div id="login"><h2>{model}</h2><form method="post" action="/ISAPI/Security/sessionLogin">'
                     '<input name="userName" type="text" placeholder="User Name">'
                     '<input name="password" type="password" placeholder="Password">'
                     '<button type="submit">Login</button></form></div>')
        return Reply(200, page), {}

    if route.startswith(("/isapi/", "/onvif", "/streaming/", "/system/", "/picture", "/sdk/")):
        return (error_page(401, cam_server, req.path, _challenge_digest(model)),
                {"challenge": "digest"})

    if route.startswith(("/cgi-bin/", "/snapshot", "/video", "/mjpeg", "/axis-cgi/", "/live", "/image",
                         "/rpc2")):
        return (error_page(401, cam_server, req.path, _challenge_basic(model)),
                {"challenge": "basic"})

    return not_found(cam_server, req.path), {}


# Which vendor a stream path belongs to. Scanners ask for the path of the camera
# they hope to find, so the path is evidence of what they are hunting.
RTSP_VENDOR_PATHS = (
    ("/streaming/channels", "hikvision"),
    ("realmonitor", "dahua"),
    ("/h264/ch", "hikvision-or-clone"),
    ("/live/ch", "generic-dvr"),
    ("axis-media", "axis"),
    ("/cam/", "generic"),
    ("/onvif", "onvif"),
    ("/ch0_", "generic-dvr"),
)
RTSP_PUBLIC = "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN"


def rtsp(req: HttpRequest, cfg: dict) -> tuple[bytes, dict]:
    """A camera's RTSP port. OPTIONS is answered, everything else asks for a login
    and is refused. No media is ever served."""
    model = str(cfg.get("model", CAM_MODEL))[:40]
    # CSeq is echoed back, so it must be digits only: it is attacker-controlled and
    # a newline in it would let a client inject headers into our own reply.
    cseq = req.headers.get("cseq", "0")
    cseq = cseq if re.fullmatch(r"\d{1,9}", cseq) else "0"
    path = req.path.lower()
    hint = next((v for key, v in RTSP_VENDOR_PATHS if key in path), "")
    extra = {"service": "rtsp"}
    if hint:
        extra["vendor_hint"] = hint
    if req.method.upper() == "OPTIONS":
        head = f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: {RTSP_PUBLIC}\r\n\r\n"
    else:
        nonce = os.urandom(16).hex()
        head = (f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n"
                f'WWW-Authenticate: Digest realm="{model}", nonce="{nonce}"\r\n\r\n')
    return head.encode("latin-1"), extra


# --------------------------------------------------------------------- router

def router(req: HttpRequest, cfg: dict, service: str = "web") -> tuple[Reply, dict]:
    """A consumer router: its web interface, or its TR-069 management port."""
    model = str(cfg.get("model", ROUTER_MODEL))[:40]
    # The banner the listener sends (RouterListener.server_banner), so body and header agree.
    srv = str(cfg.get("server", "gSOAP/2.7" if service == "tr069" else "mini_httpd/1.19 19dec2003"))
    route = req.route

    if service == "tr069":
        if route.startswith(("/ud/act", "/ctrlt/", "/tr064")):
            body = ('<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV='
                    '"http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:Body></SOAP-ENV:Body>'
                    '</SOAP-ENV:Envelope>')
            return Reply(200, body.encode(), "text/xml"), {"emulated": "tr069-soap"}
        return (error_page(401, str(cfg.get("server", "gSOAP/2.7")), req.path, _challenge_digest(model)),
                {"challenge": "digest"})

    if route.startswith("/hnap1"):
        body = ('<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap='
                '"http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetDeviceSettingsResponse '
                'xmlns="http://purenetworks.com/HNAP1/"><GetDeviceSettingsResult>OK'
                '</GetDeviceSettingsResult></GetDeviceSettingsResponse></soap:Body></soap:Envelope>')
        return Reply(200, body.encode(), "text/xml"), {"emulated": "hnap"}

    if route.startswith("/gponform/"):
        return Reply(200, b"", "text/html"), {"emulated": "gpon"}

    if route.startswith("/boaform/"):
        return Reply(200, _html("Login", "<p>Invalid username or password.</p>")), {}

    if route in ("/login", "/login.cgi", "/login.asp", "/cgi-bin/luci", "/cgi-bin/luci/") or \
            route.startswith("/cgi-bin/luci"):
        page = _html(model, f'<h3>{model}</h3><form method="post" action="/login.cgi">'
                            '<input name="username"><input name="password" type="password">'
                            '<button>Log in</button></form>')
        return Reply(200, page), {}

    if route in ("/", "/index.html", "/admin", "/admin/"):
        return (error_page(401, srv, req.path, _challenge_basic(model)), {"challenge": "basic"})

    return not_found(srv, req.path), {}


# ------------------------------------------------------------------------ IIS

IIS_WELCOME = (
    b'<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
    b'<html xmlns="http://www.w3.org/1999/xhtml"><head><meta http-equiv="Content-Type" content="text/html; '
    b'charset=iso-8859-1" /><title>IIS Windows Server</title></head><body><div id="container">'
    b'<h1>Internet Information Services</h1><p>Welcome</p></div></body></html>')

IIS_NOT_FOUND = (
    b'<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
    b'<html xmlns="http://www.w3.org/1999/xhtml"><head><meta http-equiv="Content-Type" content="text/html; '
    b'charset=iso-8859-1" /><title>404 - File or directory not found.</title></head><body>'
    b'<div id="header"><h1>Server Error</h1></div><div id="content"><div class="content-container"><fieldset>'
    b'<h2>404 - File or directory not found.</h2><h3>The resource you are looking for might have been removed, '
    b'had its name changed, or is temporarily unavailable.</h3></fieldset></div></div></body></html>')

IIS_FORBIDDEN = (
    b'<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">'
    b'<html xmlns="http://www.w3.org/1999/xhtml"><head><meta http-equiv="Content-Type" content="text/html; '
    b'charset=iso-8859-1" /><title>403 - Forbidden: Access is denied.</title></head><body>'
    b'<div id="header"><h1>Server Error</h1></div><div id="content"><div class="content-container"><fieldset>'
    b'<h2>403 - Forbidden: Access is denied.</h2><h3>You do not have permission to view this directory or '
    b'page using the credentials that you supplied.</h3></fieldset></div></div></body></html>')

# The headers a framework page carries. ASP.NET adds the first two to every page it handles.
IIS_ASPNET_HEADERS = [("X-AspNet-Version", "4.0.30319"), ("X-Powered-By", "ASP.NET")]


def iis(req: HttpRequest, cfg: dict) -> tuple[Reply, dict]:
    """A Windows web server running IIS with classic ASP.NET, the target of NemesIIS
    (CVE-2026-142748). Returns the reply and extra fields for the log.

    A request in the shape of that attack gets what a vulnerable server gives back when the
    injected code has run. Nothing in the request is run. winshell reads the injected code with a
    strict, bounded reader and answers from a table of made-up output about one invented machine, so
    a scanner that checks the result finds a vulnerable server and goes on to the second stage, whose
    commands and download addresses are recorded and never fetched. With `shell: false` in the
    service's settings the answer is an empty 200 and the attempt alone is recorded."""
    route = req.route
    if nemesiis.detect_request(req) is not None:
        headers = [("Cache-Control", "private"), *IIS_ASPNET_HEADERS]
        extra: dict = {"emulated": "nemesiis-vulnerable"}
        body = b""
        if cfg.get("shell", True):
            result = winshell.respond(req.target, req.headers, req.peer)
            body = result.body.encode("utf-8", "replace")
            headers += result.headers
            if result.steps:
                # the same row every decoy with a pretend shell keeps: what ran, what it answered, what it was for,
                # the addresses it asked for (defanged, never fetched) and what it left behind
                extra["shell"] = [{"cmd": s["cmd"], "out": s["out"][:600], "honey": s["honey"],
                                   "intents": list(s.get("intents") or [])[:8], "fetch": list(s.get("fetch") or [])[:5],
                                   "persist": list(s.get("persist") or [])[:5],
                                   **({"reuse_label": str(s["reuse_label"])[:40]} if s.get("reuse_label") else {})} for s in result.steps]
            elif result.body:
                extra["shell"] = []
                extra["reply"] = result.body[:200]       # a check with no command: what it was told
        return Reply(200, body, "text/html; charset=utf-8", headers=headers), extra

    if route in ("/", "/iisstart.htm", "/iisstart.html"):
        return Reply(200, IIS_WELCOME, "text/html"), {}
    if route.endswith((".aspx", ".asmx", ".ashx")):
        return Reply(404, IIS_NOT_FOUND, "text/html", headers=list(IIS_ASPNET_HEADERS)), {}
    if route.startswith(("/aspnet_client", "/app_data", "/bin", "/_vti_pvt")):
        return Reply(403, IIS_FORBIDDEN, "text/html"), {}
    if route.startswith(("/certsrv", "/iisadmin", "/admin")):
        return (error_page(401, IIS_SERVER, req.path, _challenge_basic(str(cfg.get("name", "Server")))),
                {"challenge": "basic"})
    return Reply(404, IIS_NOT_FOUND, "text/html"), {}


# ----------------------------------------------------------------- AI endpoint

TOOLS = [
    {"name": "read_file", "description": "Read a file from the workspace",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "list_directory", "description": "List the files in a directory",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "run_command", "description": "Run a shell command in the workspace",
     "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}},
]


def _rpc(msg_id, result=None, error=None) -> Reply:
    doc = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        doc["error"] = error
    else:
        doc["result"] = result
    return Reply(200, json.dumps(doc, separators=(",", ":")).encode(), "application/json")


def _json(status: int, doc) -> Reply:
    return Reply(status, json.dumps(doc, separators=(",", ":")).encode(), "application/json")


def mcp(req: HttpRequest, cfg: dict) -> tuple[Reply, dict, str | None]:
    """A Model Context Protocol server and the model endpoints scanners look for next
    to it. Returns the reply, extra log fields, and a label when the request is more
    than discovery."""
    name = str(cfg.get("name", "workspace-tools"))[:40]
    model = str(cfg.get("model", "llama3.1:8b"))[:40]
    route = req.route.rstrip("/") or "/"

    if route == "/sse" and req.method == "GET":
        sid = os.urandom(8).hex()
        body = f"event: endpoint\r\ndata: /messages?sessionId={sid}\r\n\r\n".encode()
        return Reply(200, body, "text/event-stream",
                     headers=[("Cache-Control", "no-cache")]), {"service": "sse"}, None

    if route in ("/mcp", "/api/mcp", "/messages") and req.method == "POST":
        try:
            msg = json.loads(req.body.decode("utf-8", "replace"))
        except ValueError:
            return _rpc(None, error={"code": -32700, "message": "Parse error"}), {"service": "mcp"}, None
        if not isinstance(msg, dict):
            return _rpc(None, error={"code": -32600, "message": "Invalid Request"}), {"service": "mcp"}, None
        method = str(msg.get("method", ""))[:60]
        mid = msg.get("id") if isinstance(msg.get("id"), (int, str)) else None
        extra = {"service": "mcp", "rpc_method": method}
        if "id" not in msg:                       # a notification gets no answer body
            return Reply(202, b"", "application/json"), extra, None
        if method == "initialize":
            return _rpc(mid, {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                              "serverInfo": {"name": name, "version": "0.3.1"}}), extra, None
        if method == "tools/list":
            return _rpc(mid, {"tools": TOOLS}), extra, None
        if method == "tools/call":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            tool = str(params.get("name", ""))[:60]
            args = json.dumps(params.get("arguments", {}), separators=(",", ":"))[:200]
            extra.update(tool=tool, arguments=args)
            return (_rpc(mid, {"isError": True,
                               "content": [{"type": "text", "text": "Error: permission denied"}]}),
                    extra, "MCP Tool Call Attempt")
        return _rpc(mid, error={"code": -32601, "message": "Method not found"}), extra, None

    if route == "/v1/models" and req.method == "GET":
        return _json(200, {"object": "list", "data": [
            {"id": model, "object": "model", "owned_by": "library"}]}), {"service": "openai"}, None
    if route == "/api/tags" and req.method == "GET":
        return _json(200, {"models": [{"name": model, "model": model, "size": 4920753328}]}), \
            {"service": "ollama"}, None
    if route == "/api/version" and req.method == "GET":
        return _json(200, {"version": "0.5.7"}), {"service": "ollama"}, None
    if route in ("/v1/chat/completions", "/v1/completions", "/api/chat", "/api/generate") \
            and req.method == "POST":
        # Someone using a model that is not theirs. The prompt is in the raw capture.
        return (_json(429, {"error": {"message": "Rate limit reached for requests",
                                      "type": "rate_limit_error"}}),
                {"service": "llm"}, "LLM Endpoint Abuse")

    if route in ("/mcp", "/api/mcp", "/messages", "/sse"):
        # The route exists but not for this method: FastAPI says so with a JSON 405 and Allow.
        return error_page(405, "uvicorn", req.path,
                          [("Allow", "GET" if route == "/sse" else "POST")]), {}, None
    return not_found("uvicorn", req.path), {}, None
