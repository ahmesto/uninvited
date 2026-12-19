"""The first half of an RDP login with Network Level Authentication, enough to learn who is knocking.

A client that wants NLA sends its Windows account name, the domain and its own computer name inside
the NTLM "authenticate" message, before any password is checked. This module answers the RDP
negotiation, the TLS handshake and the NTLM challenge so that message arrives, reads the three names
out of it, then tells the client the logon failed. That is all: there is no desktop and no session.

What is kept: the user name, the domain and the workstation name. What is not: the NTLM response
itself (a hash an attacker could try to crack offline) is never read into a field or stored.
The certificate is generated here, in memory, for the invented machine and has no private value.
"""
from __future__ import annotations

import os
import ssl
import struct
import tempfile
import time

PROTOCOL_SSL = 1
PROTOCOL_HYBRID = 2
NTLM = b"NTLMSSP\x00"
HOST = "SRV-WEB04"

_ctx: dict[str, ssl.SSLContext] = {}
cert_dir: str | None = None      # where the certificate lives; SshPot sets it beside the SSH host key
CERT_FILE, KEY_FILE = "rdp_cert.pem", "rdp_key.pem"

# What Windows Server 2019 Schannel offers for TLS 1.2, in its order. Used only when this OpenSSL
# accepts every name; otherwise the library defaults stay.
SCHANNEL_CIPHERS = (
    "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-SHA384",
    "ECDHE-RSA-AES128-SHA256", "ECDHE-RSA-AES256-SHA", "ECDHE-RSA-AES128-SHA",
    "AES256-GCM-SHA384", "AES128-GCM-SHA256", "AES256-SHA256", "AES128-SHA256", "AES256-SHA", "AES128-SHA",
)


def negotiation_failure(code: int) -> bytes:
    """X.224 connection confirm carrying RDP_NEG_FAILURE with the given failure code."""
    return b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x03\x00\x08\x00" + struct.pack("<I", code)


HYBRID_REQUIRED_BY_SERVER = 5
SSL_NOT_ALLOWED_BY_SERVER = 2


def requested_protocols(raw: bytes) -> int | None:
    """The protocols a client's X.224 connection request offers, or None when it sends no negotiation block."""
    if len(raw) >= 19 and raw[-8] == 1 and raw[-6:-4] == b"\x08\x00":
        return struct.unpack("<I", raw[-4:])[0]
    return None


def confirm(selected: int) -> bytes:
    """X.224 connection confirm that selects `selected` (TPKT, X.224, RDP_NEG_RSP)."""
    return b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00" + b"\x02\x00\x08\x00" + struct.pack("<I", selected)


def _new_cert(cn: str = HOST) -> tuple[bytes, bytes]:
    """A fresh self-signed certificate and key (PEM) for the invented machine (or, with `cn`, for another
    invented server such as a cluster API). Like a Windows RDP certificate it lasts about six months and was
    issued some weeks ago."""
    import datetime
    import random
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=random.randint(20, 160))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + datetime.timedelta(days=183))
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))


def _usable(cert_pem: bytes, cn: str = HOST) -> bool:
    """True when a stored certificate is ours (for `cn`) and has more than a day left."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        have = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        left = cert.not_valid_after_utc - datetime.datetime.now(datetime.UTC)
        return have == cn and left > datetime.timedelta(days=1)
    except Exception:
        return False


def _stored(folder: str, cn: str = HOST, files: tuple[str, str] | None = None) -> tuple[str, str]:
    """Paths of a persisted certificate and key in `folder`, made if absent or expired. Raises OSError
    when the folder cannot be written."""
    os.makedirs(folder, exist_ok=True)
    cert_file, key_file = files or (CERT_FILE, KEY_FILE)
    cert_path, key_path = os.path.join(folder, cert_file), os.path.join(folder, key_file)
    try:
        with open(cert_path, "rb") as fh:
            if _usable(fh.read(), cn) and os.path.exists(key_path):
                return cert_path, key_path
    except OSError:
        pass
    cert_pem, key_pem = _new_cert(cn)
    with open(key_path, "wb") as fh:
        fh.write(key_pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    with open(cert_path, "wb") as fh:
        fh.write(cert_pem)
    return cert_path, key_path


def _harden(ctx: ssl.SSLContext) -> None:
    """TLS 1.2 at most, like the Windows Server 2016 to 2019 this pretends to be, with Schannel's cipher
    list when this OpenSSL has all of it."""
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        probe.set_ciphers(":".join(SCHANNEL_CIPHERS))
        have = {c["name"] for c in probe.get_ciphers()}
        if all(c in have for c in SCHANNEL_CIPHERS):
            ctx.set_ciphers(":".join(SCHANNEL_CIPHERS))
    except ssl.SSLError:
        pass


def tls_context(folder: str | None = None, cn: str = HOST, files: tuple[str, str] | None = None,
                windows: bool = True) -> ssl.SSLContext:
    """A server context with a self-signed certificate for the invented machine. The certificate is kept
    in `folder` (default: `cert_dir`) so its serial and dates survive a restart, as a real server's do;
    with no folder, or one that cannot be written, it lives in memory only. Built once per folder.
    `cn`, `files` and `windows=False` make the same thing for another invented server (the cluster
    decoys): another name, its own file names, and the library's TLS defaults instead of Schannel's."""
    folder = folder or cert_dir
    memo = (folder or "") + "|" + cn + "|" + str(windows)
    if memo in _ctx:
        return _ctx[memo]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if windows:
        _harden(ctx)
    paths = None
    if folder:
        try:
            paths = _stored(folder, cn, files)
        except OSError:
            paths = None
    if paths is not None:
        ctx.load_cert_chain(*paths)
    else:
        cert_pem, key_pem = _new_cert(cn)
        scratch = tempfile.mkdtemp()
        cert_path, key_path = os.path.join(scratch, "c.pem"), os.path.join(scratch, "k.pem")
        try:
            with open(cert_path, "wb") as fh:
                fh.write(cert_pem)
            with open(key_path, "wb") as fh:
                fh.write(key_pem)
            ctx.load_cert_chain(cert_path, key_path)
        finally:
            for p in (cert_path, key_path):
                try:
                    os.remove(p)
                except OSError:
                    pass
            try:
                os.rmdir(scratch)
            except OSError:
                pass
    _ctx[memo] = ctx
    return ctx


# ----------------------------------------------------------------------------- DER, just what CredSSP needs

def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    length = bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + struct.pack(">H", n))
    return bytes([tag]) + length + body


def ts_request_with_token(token: bytes) -> bytes:
    """A CredSSP TSRequest (version 6) carrying one NTLM token."""
    version = _der(0xA0, _der(0x02, b"\x06"))
    tokens = _der(0xA1, _der(0x30, _der(0x30, _der(0xA0, _der(0x04, token)))))
    return _der(0x30, version + tokens)


def ts_request_logon_failure() -> bytes:
    """A CredSSP TSRequest whose error code is STATUS_LOGON_FAILURE (0xC000006D)."""
    return _der(0x30, _der(0xA0, _der(0x02, b"\x06")) + _der(0xA4, _der(0x02, b"\xc0\x00\x00\x6d")))


def find_ntlm(data: bytes) -> tuple[int, bytes] | None:
    """(message type, message) for the first NTLM message inside a TSRequest, or None."""
    i = data.find(NTLM)
    if i < 0 or len(data) < i + 12:
        return None
    return struct.unpack("<I", data[i + 8:i + 12])[0], data[i:]


def challenge() -> bytes:
    """An NTLM CHALLENGE for the invented machine: name, domain and a timestamp, a random server challenge."""
    def av(kind: int, value: bytes) -> bytes:
        return struct.pack("<HH", kind, len(value)) + value

    name = HOST.encode("utf-16-le")
    filetime = int((time.time() + 11644473600) * 10_000_000)
    info = (av(2, name) + av(1, name) + av(4, name) + av(3, name) + av(7, struct.pack("<Q", filetime)) + av(0, b""))
    target = name
    header = 56
    flags = 0xE2898215
    msg = (NTLM + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), header)
           + struct.pack("<I", flags) + os.urandom(8) + b"\x00" * 8
           + struct.pack("<HHI", len(info), len(info), header + len(target))
           + b"\x0a\x00\x63\x45\x00\x00\x00\x0f" + target + info)
    return msg


def _field(msg: bytes, at: int, unicode_: bool) -> str:
    if len(msg) < at + 8:
        return ""
    length, _, offset = struct.unpack("<HHI", msg[at:at + 8])
    if length > 256 or offset + length > len(msg):
        return ""
    raw = msg[offset:offset + length]
    return raw.decode("utf-16-le" if unicode_ else "latin-1", "replace")[:64]


def authenticate_names(msg: bytes) -> dict[str, str]:
    """The domain, user and workstation named in an NTLM AUTHENTICATE message. Nothing else is read out."""
    if len(msg) < 64 or not msg.startswith(NTLM):
        return {}
    flags = struct.unpack("<I", msg[60:64])[0]
    uni = bool(flags & 1)
    return {"domain": _field(msg, 28, uni), "user": _field(msg, 36, uni), "workstation": _field(msg, 44, uni)}
