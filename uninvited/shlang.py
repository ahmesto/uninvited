"""The shell language the fake Linux box speaks, apart from any one command.

A scanner that wants to know whether it is on a real machine does not ask for /etc/passwd. It sends a few tiny
programs whose answers only a real `sh` gives: a function it defines and calls, `set --` and "$#", "$$", an
arithmetic expansion, a command substitution. This module is that part of sh: reading a line into commands
(quote aware), expanding $VAR ${VAR:-x} $(cmd) $((1+2)) and `cmd`, evaluating arithmetic, printf, and test.

Nothing here runs a program or touches the machine. `$(cmd)` and backticks hand the text back to the caller's
own fake shell, which answers from its table of made-up output. Everything is bounded: expansions, depth,
exponents, loop counts (in the caller), and the size of any one result.
"""
from __future__ import annotations

import fnmatch
import functools
import hashlib
import random
import re
import time
from collections.abc import Callable

HOST = "mail"
def BASE(sess):
    return {}          # set by linuxshell: the environment the box reports
MAX_RESULT = 2000
MAX_EXPR = 160
MAX_DEPTH = 4
GLOB: Callable | None = None              # set by linuxshell: (sess, pattern) -> the paths that match
HOMES: Callable | None = None             # set by linuxshell: (sess, name) -> a home directory, or None
MAX_WORDS = 100                           # most words one brace or glob pattern may grow into
MAX_ARRAY = 200
MAX_PRINTF_WIDTH = 4096                   # widest field or longest precision printf will honour
MAX_PRINTF_OUT = 8192
MAX_SUBJECT = 2000                        # longest text a visitor's pattern is ever matched against
MAX_PATTERN = 120                         # longest regex that is read as a regex
MAX_WILD = 4                              # most * and ? one shell pattern may use
BASH_VERSION = "5.1.16(1)-release"


# ------------------------------------------------------------------ small facts

HOST_OF = None       # set by the shell that uses this module: session -> the host name it shows
PIDS = None          # set by the shell that uses this module: session -> (the shell's pid, its parent's), so $$ and $PPID agree with ps and the logs


def pid_for(peer: str) -> int:
    """A process id for $$ that stays the same for one visitor, as a real shell's does."""
    return 1800 + int(hashlib.sha1(("pid:" + peer).encode()).hexdigest()[:6], 16) % 28000


def quote(word: str) -> str:
    return "'" + word.replace("'", "'\\''") + "'" if word else "''"


# ------------------------------------------------------------------ arithmetic

_TOK = re.compile(r"\s*(0[xX][0-9a-fA-F]+|\d+|[A-Za-z_]\w*|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>&|^~!?:])")


def _wrap(n: int) -> int:
    n &= (1 << 64) - 1
    return n - (1 << 64) if n >> 63 else n


class _Arith:
    def __init__(self, text: str, lookup: Callable[[str], int]):
        self.toks, pos = [], 0
        text = text.strip()
        if len(text) > MAX_EXPR:
            raise ValueError("expression too long")
        while pos < len(text):
            m = _TOK.match(text, pos)
            if not m:
                raise ValueError("syntax error")
            self.toks.append(m.group(1))
            pos = m.end()
            while pos < len(text) and text[pos].isspace():
                pos += 1
        self.i, self.lookup = 0, lookup

    def peek(self) -> str:
        return self.toks[self.i] if self.i < len(self.toks) else ""

    def take(self) -> str:
        t = self.peek()
        self.i += 1
        return t

    def run(self) -> int:
        if not self.toks:
            return 0
        v = self.ternary()
        if self.i != len(self.toks):
            raise ValueError("syntax error")
        return v

    def ternary(self) -> int:
        c = self.binary(0)
        if self.peek() == "?":
            self.take()
            a = self.ternary()
            if self.take() != ":":
                raise ValueError("syntax error")
            b = self.ternary()
            return a if c else b
        return c

    LEVELS = [("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", "<=", ">", ">="), ("<<", ">>"), ("+", "-"), ("*", "/", "%")]

    def binary(self, level: int) -> int:
        if level == len(self.LEVELS):
            return self.unary()
        left = self.binary(level + 1)
        while self.peek() in self.LEVELS[level]:
            op = self.take()
            right = self.binary(level + 1)
            left = self.apply(op, left, right)
        return left

    @staticmethod
    def apply(op: str, a: int, b: int) -> int:
        if op in ("/", "%"):
            if b == 0:
                raise ValueError("division by 0")
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return _wrap(q if op == "/" else a - b * q)
        return _wrap({
            "||": int(bool(a or b)), "&&": int(bool(a and b)), "|": a | b, "^": a ^ b, "&": a & b, "==": int(a == b), "!=": int(a != b),
            "<": int(a < b), "<=": int(a <= b), ">": int(a > b), ">=": int(a >= b),
            "<<": a << max(0, min(b, 64)), ">>": a >> max(0, min(b, 64)), "+": a + b, "-": a - b, "*": a * b,
        }[op])

    def unary(self) -> int:
        t = self.peek()
        if t in ("-", "+", "!", "~"):
            self.take()
            v = self.unary()
            return _wrap({"-": -v, "+": v, "!": int(not v), "~": ~v}[t])
        base = self.primary()
        if self.peek() == "**":
            self.take()
            exp = self.unary()
            if exp < 0:
                raise ValueError("exponent less than 0")
            return _wrap(pow(base, exp, 1 << 64))
        return base

    def primary(self) -> int:
        t = self.take()
        if t == "(":
            v = self.ternary()
            if self.take() != ")":
                raise ValueError("syntax error")
            return v
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", t):
            return _wrap(int(t, 16))
        if t.isdigit():
            return _wrap(int(t, 8) if len(t) > 1 and t[0] == "0" and set(t) <= set("01234567") else int(t))
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return self.lookup(t)
        raise ValueError("syntax error")


def arith(expr: str, sess, depth: int = 0) -> int:
    """$(( )) as bash does it: 64-bit signed integers, C operators, bare names are variables (0 when unset).
    A leading `name = expr` assigns."""
    m = re.match(r"^\s*([A-Za-z_]\w*)\s*(?:([-+*/%])?=)(?!=)(.*)$", expr, re.S)
    if m:
        cur = getvar(m.group(1), sess)
        val = arith(m.group(3), sess, depth)
        if m.group(2):
            val = _Arith.apply(m.group(2), _to_int(cur), val)
        sess.env[m.group(1)] = str(val)
        return val

    def lookup(name: str) -> int:
        if depth > MAX_DEPTH:
            return 0
        raw = getvar(name, sess)
        try:
            return _wrap(int(raw))
        except (TypeError, ValueError):
            return arith(raw, sess, depth + 1) if raw and re.fullmatch(r"[\w\s+*/%()-]+", raw) else 0

    return _Arith(expr, lookup).run()


def _to_int(raw: str | None) -> int:
    try:
        return int(raw or 0)
    except ValueError:
        return 0


# ------------------------------------------------------------------ variables

def getvar(name: str, sess) -> str:
    if name.isdigit():
        n = int(name)
        return getattr(sess, "argv0", "bash") if n == 0 else (sess.params[n - 1] if n <= len(sess.params) else "")
    if name == "#":
        return str(len(sess.params))
    if name == "?":
        return str(sess.last_rc)
    if name == "$":
        return str(PIDS(sess)[0]) if PIDS else str(pid_for(sess.peer))
    if name in ("@", "*"):
        return " ".join(sess.params)
    if name == "!":
        return ""
    arrs = getattr(sess, "arrays", None)
    if arrs and name in arrs and name not in sess.env:
        return "" if name in getattr(sess, "assoc", ()) else str(arrs[name].get(0, ""))
    special = {
        "UID": "0" if sess.user == "root" else "1000", "EUID": "0" if sess.user == "root" else "1000", "PPID": str(PIDS(sess)[1]) if PIDS else "1",
        "BASH_VERSION": BASH_VERSION, "OSTYPE": "linux-gnu", "HOSTTYPE": "x86_64", "MACHTYPE": "x86_64-pc-linux-gnu",
        "HOSTNAME": HOST, "LINENO": "1", "SECONDS": "0", "RANDOM": str(random.randint(0, 32767)), "IFS": " \t\n",
        "OPTIND": "1", "PS1": r"\u@\h:\w\$ ",
    }
    if name in sess.env:
        return sess.env[name]
    if getattr(getattr(sess, "persona", None), "embedded", False):          # ash on a small device: none of bash's own variables
        special = {k: v for k, v in special.items() if k in ("PPID", "IFS", "OPTIND", "LINENO")}
        special["PS1"] = r"\w \$ "
    elif name == "HOSTNAME" and HOST_OF:
        return HOST_OF(sess)
    if name in special:
        return special[name]
    return BASE(sess).get(name, "")


def isset(name: str, sess) -> bool:
    return name in sess.env or name in getattr(sess, "arrays", ()) or name in BASE(sess) or name in ("UID", "EUID", "HOSTNAME", "BASH_VERSION", "RANDOM", "PPID") or (
        name.isdigit() and (int(name) == 0 or int(name) <= len(sess.params))) or name in ("#", "?", "$", "@", "*")


_ARR = re.compile(r"^([A-Za-z_]\w*)\[([^\]]*)\](.*)$", re.S)
_MULTI = re.compile(r"^(!?)([A-Za-z_]\w*)\[([@*])\](?::(-?\d+)(?::(\d+))?)?$")


def arr_values(name: str, sess) -> list[str]:
    d = getattr(sess, "arrays", {}).get(name)
    if d is None:
        return [getvar(name, sess)] if name in sess.env else []
    if name in getattr(sess, "assoc", ()):
        return [str(v) for v in d.values()]
    return [str(d[k]) for k in sorted(d)]


def arr_keys(name: str, sess) -> list[str]:
    d = getattr(sess, "arrays", {}).get(name)
    if d is None:
        return ["0"] if name in sess.env else []
    return [str(k) for k in (d if name in getattr(sess, "assoc", ()) else sorted(d))]


def arr_key(name: str, raw: str, sess, run: Callable[[str], str], depth: int = 0):
    """The key a subscript names: text for an associative array, a whole number for the others."""
    if name in getattr(sess, "assoc", ()):
        return literal(expand(raw, sess, run, quote_results=True, depth=depth + 1))
    try:
        n = arith(expand(raw, sess, run, quote_results=False, depth=depth + 1), sess)
    except (ValueError, RecursionError):
        return 0
    if n < 0:
        d = getattr(sess, "arrays", {}).get(name) or {}
        n += (max(d) + 1) if d else 0
    return n


def arr_get(name: str, raw: str, sess, run: Callable[[str], str], depth: int = 0) -> tuple[str, bool]:
    """(value, unset) of name[raw]."""
    key = arr_key(name, raw, sess, run, depth)
    d = getattr(sess, "arrays", {}).get(name)
    if d is None:
        return (getvar(name, sess), False) if key == 0 and name in sess.env else ("", True)
    if key in d:
        return str(d[key]), False
    return "", True


def multi(body: str, sess):
    """${a[@]} ${a[*]} ${!a[@]} ${a[@]:1:2}: (list of words, whether it was @), or None when body is something else."""
    m = _MULTI.match(body)
    if not m:
        return None
    bang, name, at, start, length = m.groups()
    items = arr_keys(name, sess) if bang else arr_values(name, sess)
    if start is not None:
        s = int(start)
        if s < 0:
            s = max(0, len(items) + s)
        items = items[s:s + int(length)] if length is not None else items[s:]
    return items, at == "@"


def _param(body: str, sess, run: Callable[[str], str], depth: int) -> str:
    """The inside of ${ }."""
    if body.startswith("#") and len(body) > 1:
        mm = _ARR.match(body[1:])
        if mm and not mm.group(3):
            if mm.group(2) in ("@", "*"):
                return str(len(arr_values(mm.group(1), sess)))
            return str(len(arr_get(mm.group(1), mm.group(2), sess, run, depth)[0]))
        return str(len(getvar(body[1:], sess)))
    if body.startswith("!") and len(body) > 1:
        mm = _ARR.match(body[1:])
        if mm and mm.group(2) in ("@", "*") and not mm.group(3):
            return " ".join(arr_keys(mm.group(1), sess))
        if re.fullmatch(r"[A-Za-z_]\w*", body[1:]):
            return getvar(getvar(body[1:], sess), sess)
        return ""
    mm = _ARR.match(body)
    if mm:
        name, rest = mm.group(1), mm.group(3)
        if mm.group(2) in ("@", "*"):
            vals = arr_values(name, sess)
            val, unset = " ".join(vals), not vals
        else:
            val, unset = arr_get(name, mm.group(2), sess, run, depth)
    else:
        m = re.match(r"^([A-Za-z_]\w*|\d+|[@*#?$!])(.*)$", body, re.S)
        if not m:
            return ""
        name, rest = m.group(1), m.group(2)
        val = getvar(name, sess)
        unset = not isset(name, sess)
    if not rest:
        return val

    def word(text: str) -> str:
        return expand(text, sess, run, quote_results=False, depth=depth + 1)

    if rest[:2] in (":-", ":=", ":+", ":?") or rest[:1] in ("-", "=", "+", "?"):
        colon = rest[0] == ":"
        op, arg = (rest[1], rest[2:]) if colon else (rest[0], rest[1:])
        empty = unset or (colon and val == "")
        if op == "-":
            return word(arg) if empty else val
        if op == "=":
            if empty and re.fullmatch(r"[A-Za-z_]\w*", name):
                sess.env[name] = word(arg)[:200]
                return sess.env[name]
            return val
        if op == "+":
            return "" if empty else word(arg)
        return val if not empty else ""
    if rest[0] in "#%":
        longest = rest[:2] in ("##", "%%")
        pat = word(rest[2:] if longest else rest[1:])
        pat, cap = _glob_prep(pat)
        if rest[0] == "#":
            top = min(len(val), cap)
            cuts = range(top, -1, -1) if longest else range(top + 1)
            for tick, k in enumerate(cuts):
                if tick % 64 == 0 and out_of_time(sess):
                    break
                if fnmatch.fnmatchcase(val[:k], pat):
                    return val[k:]
            return val
        low = max(0, len(val) - cap)
        cuts = range(low, len(val) + 1) if longest else range(len(val), low - 1, -1)
        for tick, k in enumerate(cuts):
            if tick % 64 == 0 and out_of_time(sess):
                break
            if fnmatch.fnmatchcase(val[k:], pat):
                return val[:k]
        return val
    if rest[0] == "/":
        all_ = rest[:2] == "//"
        parts = (rest[2:] if all_ else rest[1:]).split("/", 1)
        pat, rep = word(parts[0]), word(parts[1]) if len(parts) > 1 else ""
        if not pat:
            return val
        if "*" in pat or "?" in pat or "[" in pat:
            return glob_sub(val, pat, rep, all_, sess)
        return val.replace(pat, rep) if all_ else val.replace(pat, rep, 1)
    if rest[0] == ":":
        parts = rest[1:].split(":")
        try:
            start = int(arith(word(parts[0]) or "0", sess))
            length = int(arith(word(parts[1]), sess)) if len(parts) > 1 and parts[1] != "" else None
        except ValueError:
            return ""
        if start < 0:
            start = max(0, len(val) + start)
        return val[start:start + length] if length is not None and length >= 0 else val[start:]
    if rest in ("^^", "^"):
        return val.upper() if rest == "^^" else val[:1].upper() + val[1:]
    if rest in (",,", ","):
        return val.lower() if rest == ",," else val[:1].lower() + val[1:]
    return val


# ------------------------------------------------------------------ expansion

def _close(text: str, i: int, open_: str, close_: str) -> int:
    """Index of the bracket that closes the one just before i, or -1. Quotes are skipped."""
    depth, sq, dq = 1, False, False
    while i < len(text):
        c = text[i]
        if c == "\\" and not sq:
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and not dq:
            if c == open_:
                depth += 1
            elif c == close_:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def expand(text: str, sess, run: Callable[[str], str], quote_results: bool = True, depth: int = 0) -> str:
    """Expand a command's text. With quote_results the answer is still shell text, so the reader that follows takes
    each substituted value as the words it should be; without it, plain values (for defaults and patterns)."""
    if "$" not in text and "`" not in text:
        return text
    if depth > MAX_DEPTH or out_of_time(sess):
        return text
    out: list[str] = []
    sq = dq = False
    i, n = 0, len(text)

    def emit_list(items: list[str], at: bool) -> None:
        kept, total = [], 0
        for v in items[:MAX_ARRAY]:
            total += len(v[:200]) + 3
            if total > MAX_RESULT:
                break
            kept.append(v[:200])
        if not quote_results:
            out.append(" ".join(kept))
        elif dq and at:
            if kept:
                out.append('"' + " ".join(quote(v) for v in kept) + '"')
        elif dq:
            emit(" ".join(kept))
        else:
            out.append(" ".join(quote(v) for v in kept))

    def emit(value: str) -> None:
        value = value[:MAX_RESULT]
        if not quote_results:
            out.append(value)
        elif dq:
            out.append(value.replace("\\", "\\\\").replace('"', '\\"'))
        else:
            out.append(" ".join(quote(w) for w in value.split()))

    while i < n:
        c = text[i]
        if c == "\\" and not sq and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif c == "`" and not sq:
            end = text.find("`", i + 1)
            if end > 0:
                emit(run(text[i + 1:end]).rstrip("\n"))
                i = end + 1
                continue
        elif c == "$" and not sq and i + 1 < n:
            nxt = text[i + 1]
            if text.startswith("((", i + 1):
                end = _close(text, i + 3, "(", ")")
                if end > 0 and text[end + 1:end + 2] == ")":
                    inner = expand(text[i + 3:end], sess, run, quote_results=False, depth=depth + 1)
                    try:
                        emit(str(arith(inner, sess)))
                    except (ValueError, RecursionError):
                        emit("0")
                    i = end + 2
                    continue
            elif nxt == "(":
                end = _close(text, i + 2, "(", ")")
                if end > 0:
                    emit(run(text[i + 2:end]).rstrip("\n"))
                    i = end + 1
                    continue
            elif nxt == "{":
                end = _close(text, i + 2, "{", "}")
                if end > 0:
                    body = text[i + 2:end]
                    got = multi(body, sess) if "[" in body else None
                    if got is not None:
                        emit_list(got[0], got[1])
                    else:
                        emit(_param(body, sess, run, depth))
                    i = end + 1
                    continue
            else:
                m = re.compile(r"[A-Za-z_]\w*|\d|[?$#@*!]").match(text, i + 1)
                if m:
                    emit(getvar(m.group(0), sess))
                    i = m.end()
                    continue
        out.append(c)
        i += 1
    return "".join(out)


# ------------------------------------------------------------------ reading a line into commands

def chain(line: str) -> list[tuple[str, str]]:
    """[(operator before, command text)] split on ; && || & and newlines outside quotes, $( ), ${ }, backticks and
    ( ). A pipe stays inside its command."""
    items: list[tuple[str, str]] = []
    cur: list[str] = []
    op = ""
    sq = dq = False
    depth = 0
    case_depth = 0                    # inside case ... esac: no splitting at all
    in_dbl = False                    # inside [[ ... ]]: && and || belong to the test
    i, n = 0, len(line)

    def flush(next_op: str) -> None:
        nonlocal op
        seg = "".join(cur).strip()
        if (seg or next_op == "\n") and seg:
            items.append((op, seg))
            op = next_op
        cur.clear()

    while i < n:
        c = line[i]
        if c == "\\" and not sq and i + 1 < n:
            cur.append(line[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif c == "`" and not sq:
            end = line.find("`", i + 1)
            if end > 0:
                cur.append(line[i:end + 1])
                i = end + 1
                continue
        elif not sq and not dq:
            if c == "$" and i + 1 < n and line[i + 1] in "({":
                end = _close(line, i + 2, line[i + 1], ")" if line[i + 1] == "(" else "}")
                if end > 0:
                    cur.append(line[i:end + 1])
                    i = end + 1
                    continue
            if c in "ce[" and (i == 0 or line[i - 1] in " \t\n;&|("):
                if c == "c" and not in_dbl and line.startswith("case", i) and _CASE_HEAD.match(line, i) and (
                        case_depth or _starts_command("".join(cur))):
                    case_depth += 1
                    cur.append("case")
                    i += 4
                    continue
                if c == "e" and case_depth and line.startswith("esac", i) and _word_end(line, i + 4):
                    case_depth -= 1
                    cur.append("esac")
                    i += 4
                    continue
                if c == "[" and not case_depth and not in_dbl and line.startswith("[[", i) and line[i + 2:i + 3] in (" ", "\t") and \
                        _starts_command("".join(cur)):
                    in_dbl = True
                    cur.append("[[")
                    i += 2
                    continue
            if in_dbl and c == "]" and line.startswith("]]", i) and line[i - 1:i] in (" ", "\t") and _word_end(line, i + 2):
                in_dbl = False
                cur.append("]]")
                i += 2
                continue
            if case_depth or in_dbl:
                cur.append(c)
                i += 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth = max(0, depth - 1)
            elif not depth:
                two = line[i:i + 2]
                if two in ("&&", "||", ";;"):
                    flush("&&" if two == "&&" else "||" if two == "||" else ";")
                    i += 2
                    continue
                if c == "&" and (line[i - 1:i] in (">", "<") or line[i + 1:i + 2] == ">"):
                    pass
                elif c in ";&\n":
                    flush(c if c != "\n" else ";")
                    i += 1
                    continue
        cur.append(c)
        i += 1
    flush("")
    return items


# ------------------------------------------------------------------ printf

def _escapes(text: str) -> str:
    def one(m: re.Match) -> str:
        s = m.group(1)
        if s[0] in "xX":
            return chr(int(s[1:], 16))
        if s[0] == "0" or s[0].isdigit():
            return chr(int(s.lstrip("0") or "0", 8) % 256)
        return {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", '"': '"', "'": "'"}.get(s, "\\" + s)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", one, text, flags=re.S)


def printf(args: list[str]) -> str:
    """printf with the conversions scripts use (%s %d %i %u %x %X %o %c %b %f %e %g %%), width, precision and flags;
    the format is reused while arguments remain, as the real one does."""
    if not args:
        return "printf: usage: printf [-v var] format [arguments]\n"
    fmt, rest = _escapes(args[0][:MAX_RESULT]), list(args[1:])
    spec = re.compile(r"%([-+ #0]*)(\d{1,12}|\*)?(?:\.(\d{1,12}))?([sdiuxXocbfeEgG%])")
    out, rounds = "", 0
    while True:
        rounds += 1
        used = 0

        def take() -> str:
            nonlocal used
            used += 1
            return rest.pop(0) if rest else ""

        def conv(m: re.Match) -> str:
            flags, width, prec, kind = m.group(1), m.group(2), m.group(3), m.group(4)
            if kind == "%":
                return "%"
            w = take() if width == "*" else width
            if width == "*":
                w = str(max(-MAX_PRINTF_WIDTH, min(MAX_PRINTF_WIDTH, _num(w))))       # a width read from an argument
            elif w:
                w = str(min(int(w), MAX_PRINTF_WIDTH))
            if prec:
                prec = str(min(int(prec), MAX_PRINTF_WIDTH))
            piece = flags + (w or "") + ("." + prec if prec else "")
            arg = take()
            try:
                if kind == "s":
                    return ("%" + piece + "s") % arg
                if kind == "b":
                    return ("%" + piece + "s") % _escapes(arg)
                if kind == "c":
                    return arg[:1]
                if kind in "di":
                    return ("%" + piece + "d") % _num(arg)
                if kind == "u":
                    return ("%" + piece + "d") % (_num(arg) & ((1 << 64) - 1))
                if kind in "xXo":
                    return ("%" + piece + kind) % (_num(arg) & ((1 << 64) - 1))
                return ("%" + piece + kind) % (float(arg) if arg else 0.0)
            except (ValueError, TypeError, OverflowError, MemoryError):
                return ""

        text = spec.sub(conv, fmt)
        out += text
        if not rest or used == 0 or rounds >= 40 or len(out) > MAX_PRINTF_OUT:
            break
    return out[:MAX_PRINTF_OUT]


def _num(arg: str) -> int:
    arg = arg.strip()
    if arg[:1] in ("'", '"') and len(arg) > 1:
        return ord(arg[1])
    try:
        return int(arg, 0) if arg else 0
    except ValueError:
        try:
            return int(float(arg)) if re.fullmatch(r"-?\d+\.\d*", arg) else 0
        except (ValueError, OverflowError):
            return 0


# ------------------------------------------------------------------ test / [ ]

def test(tokens: list[str], fs: dict[str, Callable[[str], bool]], size: Callable[[str], int]) -> bool:
    """The `test` / `[` / `[[` builtin. fs has exists, dir, file, read, write, exec predicates."""
    toks = list(tokens)
    pos = 0

    def peek(k: int = 0) -> str | None:
        return toks[pos + k] if pos + k < len(toks) else None

    def primary() -> bool:
        nonlocal pos
        t = peek()
        if t is None:
            return False
        if t == "!":
            pos += 1
            return not primary()
        if t == "(":
            pos += 1
            v = or_()
            if peek() == ")":
                pos += 1
            return v
        nxt = peek(1)
        if nxt in ("=", "==", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-gt", "-le", "-ge") and peek(2) is not None:
            a, op, b = t, nxt, peek(2)
            pos += 3
            if op in ("=", "=="):
                return safe_fnmatch(a, b) if any(ch in b for ch in "*?[") else a == b
            if op == "!=":
                return a != b
            if op == "=~":
                return safe_search(b, a) is not None
            if op in ("<", ">"):
                return a < b if op == "<" else a > b
            x, y = _to_int(a), _to_int(b)
            return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-gt": x > y, "-le": x <= y, "-ge": x >= y}[op]
        if t in ("-z", "-n", "-e", "-f", "-d", "-r", "-w", "-x", "-s", "-L", "-h", "-b", "-c", "-p", "-S", "-t", "-a") and nxt is not None:
            pos += 2
            return {"-z": nxt == "", "-n": nxt != "", "-e": fs["exists"](nxt), "-a": fs["exists"](nxt), "-f": fs["file"](nxt),
                    "-d": fs["dir"](nxt), "-r": fs["read"](nxt), "-w": fs["write"](nxt), "-x": fs["exec"](nxt),
                    "-s": fs["file"](nxt) and size(nxt) > 0}.get(t, False)
        pos += 1
        return t != ""

    def and_() -> bool:
        nonlocal pos
        v = primary()
        while peek() in ("-a", "&&"):
            pos += 1
            v = primary() and v
        return v

    def or_() -> bool:
        nonlocal pos
        v = and_()
        while peek() in ("-o", "||"):
            pos += 1
            v = and_() or v
        return v

    return or_()


# ------------------------------------------------------------------ expr

def expr_cmd(args: list[str], sess) -> tuple[str, int]:
    """expr 3 + 4, expr length abc, expr a : 'a.*': the answer and the exit status (1 when the value is 0 or empty)."""
    if not args:
        return "expr: missing operand\n", 2
    if args[0] == "length" and len(args) == 2:
        return f"{len(args[1])}\n", 0
    if len(args) == 3 and args[1] == ":":
        try:
            m = safe_regex(args[2]).match(args[0])
        except re.error as e:
            return "expr: " + regex_error_text(e) + "\n", 2
        val = str(len(m.group(0))) if m else "0"
        return val + "\n", 0 if val != "0" else 1
    text = " ".join(args).replace("\\", "")
    if not re.fullmatch(r"[-+*/%()<>=!&| \d]+", text):
        return "expr: syntax error: unexpected argument\n", 2
    try:
        v = arith(text.replace(" = ", " == "), sess)
    except ValueError as e:
        return ("expr: division by zero\n" if "division" in str(e) else "expr: syntax error\n"), 2
    return f"{v}\n", 0 if v else 1


# ------------------------------------------------------------------ case, [[ ]], and what a word grows into

_CASE_HEAD = re.compile(r"case\s+(?:\"[^\"]*\"|'[^']*'|\$\{[^}]*\}|\$\([^)]*\)|[^\s;&|]+)\s+in(?=[\s;(]|$)")
_CMD_START = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "time"}


def _starts_command(pre: str) -> bool:
    return all(w in _CMD_START for w in pre.split())


def _word_end(s: str, j: int) -> bool:
    return j >= len(s) or s[j] in " \t\n;&|)("


def _dequote(text: str, lit: Callable[[str], str], raw: Callable[[str], str]) -> str:
    """Take the quotes off a word. Quoted characters go through lit, bare ones through raw."""
    out: list[str] = []
    sq = dq = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and not sq and i + 1 < n:
            if dq and text[i + 1] not in '"\\$`':
                out.append(lit("\\"))
                i += 1
                continue
            out.append(lit(text[i + 1]))
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        else:
            out.append(lit(c) if sq or dq else raw(c))
        i += 1
    return "".join(out)


def literal(text: str) -> str:
    return _dequote(text, lambda c: c, lambda c: c)


def glob_of(text: str) -> str:
    """A shell pattern as an fnmatch pattern: what was quoted matches only itself."""
    g = _dequote(text[:200], lambda c: "[" + c + "]" if c in "*?[]" else c, lambda c: c)
    return g.replace("[^", "[!")


_POSIX = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z", "space": r"\s", "xdigit": "0-9a-fA-F",
          "punct": r"!-/:-@\[-`{-~", "blank": r" \t"}


def regex_of(text: str) -> str:
    rx = _dequote(text[:200], re.escape, lambda c: c)
    return re.sub(r"\[:(\w+):\]", lambda m: _POSIX.get(m.group(1), ""), rx)


# ------------------------------------------------------------------ patterns the visitor wrote
#
# The listeners call the shell on the event loop, and the regex engine cannot be interrupted, so a pattern built to
# backtrack forever would freeze the whole honeypot. Every pattern a visitor supplies (grep, sed, awk, expr, [[ =~ ]],
# case, ${x//pat/rep}, find -name, test) becomes a matcher only through the helpers below: a risky regex is read as
# plain text, a shell pattern keeps at most MAX_WILD wildcards, and the text matched against is cut short.

_BRACE_Q = re.compile(r"\{(\d*)(,?)(\d*)\}")


def out_of_time(sess) -> bool:
    """True once this input has used up its time budget (sess.deadline, a time.monotonic() value; 0 means none)."""
    d = getattr(sess, "deadline", 0.0)
    return bool(d) and time.monotonic() > d


_ESC_LIT = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v"}


def _tokenize(p: str):
    """The pattern as [kind, src, char, quantifier] tokens (kind: lit cls any anchor open close bar; quantifier None or
    (kind, lo, hi) with kind unb / range / exact / opt), or None when it is already too dangerous to look further at."""
    toks: list[list] = []
    n, i = len(p), 0
    while i < n:
        c = p[i]
        if c == "\\":
            d = p[i + 1:i + 2]
            if d and d in "123456789":
                return None
            if d and d in "dDwWsS":
                toks.append(["cls", "\\" + d, "", None])
            elif d and d in "bBAZ":
                toks.append(["anchor", "\\" + d, "", None])
            elif d and (not d.isalnum() or d in _ESC_LIT):
                toks.append(["lit", "\\" + d, _ESC_LIT.get(d, d), None])
            else:
                toks.append(["cls", "\\" + d, "", None])
            i += 2
            continue
        if c == "[":
            j = i + 1
            if p[j:j + 1] == "^":
                j += 1
            if p[j:j + 1] == "]":
                j += 1
            while j < n and p[j] != "]":
                j += 2 if p[j] == "\\" else 1
            toks.append(["cls", p[i:j + 1], "", None])
            i = j + 1
            continue
        if c == "(":
            if p.startswith("(?", i):
                if not p.startswith("(?:", i):
                    return None
                i += 2
            toks.append(["open", "", "", None])
            i += 1
            continue
        if c in ")|^$":
            toks.append([{")": "close", "|": "bar", "^": "anchor", "$": "anchor"}[c], c, "", None])
            i += 1
            continue
        q, end = None, i + 1
        if c in "*+":
            q = ("unb", 0 if c == "*" else 1, None)
        elif c == "?":
            q = ("opt", 0, 1)
        elif c == "{":
            m = _BRACE_Q.match(p, i)
            if m and m.group(0) != "{}":
                lo = int(m.group(1) or 0)
                hi = (int(m.group(3)) if m.group(3) else None) if m.group(2) else lo
                if lo > 1000 or (hi or 0) > 1000:
                    return None
                q, end = (("exact" if hi == lo else "range"), lo, hi), m.end()
        if q is None:
            toks.append(["any", ".", "", None] if c == "." else ["lit", re.escape(c), c, None])
            i += 1
            continue
        last = toks[-1] if toks else None
        if last is None or last[0] in ("open", "bar", "anchor"):
            return None                                   # nothing to repeat
        if last[3] is not None:
            if q[0] == "opt" and not last[3][3:]:         # a*? : the ? only makes it lazy
                last[3] = last[3] + (True,)
                i = end
                continue
            return None                                   # a** a+* a{2}{3}: a quantifier on a quantifier
        last[3] = q
        i = end
    return toks


def _tree(toks: list) -> list | None:
    """The tokens with each ( ... ) folded into ["group", items, quantifier]; None when the brackets do not pair up."""
    stack: list[list] = [[]]
    for t in toks:
        if t[0] == "open":
            stack.append([])
        elif t[0] == "close":
            if len(stack) < 2:
                return None
            inner = stack.pop()
            stack[-1].append(["group", inner, t[3]])
        else:
            stack[-1].append(t)
    return stack[0] if len(stack) == 1 else None


def _cls_matches(src: str, ch: str, flags: int) -> bool:
    try:
        return re.fullmatch(src, ch, flags) is not None
    except re.error:
        return True


def _mandatory(q) -> bool:
    return q is None or q[1] >= 1


def _seq(items: list, flags: int):
    """Judge one run of items: (risky, unbounded count, optional count, strict, hard, soft, head, tail).
    strict: every unbounded quantifier sits on one class or literal and the next thing is a literal it cannot match.
    hard: holds * + ? or |; soft: holds only bounded repeats. head: the literal this run must begin with; tail: the class
    this run ends on when that is repeated without limit."""
    alts: list[list] = [[]]
    for it in items:
        if it[0] == "bar":
            alts.append([])
        else:
            alts[-1].append(it)
    if len(alts) > 1:
        tot = opt = 0
        strict, soft = True, False
        for a in alts:
            r = _seq(a, flags)
            if r[0]:
                return r
            tot, opt, strict, soft = tot + r[1], opt + r[2], strict and r[3], soft or r[5]
        return (False, tot, opt, strict, True, soft, None, None)
    count = opt = 0
    strict, hard, soft = True, False, False
    head, tail, first = None, None, True
    for it in items:
        sep = None                                      # (source, char) when this item is a mandatory literal
        gtail = None
        if it[0] == "group":
            r = _seq(it[1], flags)
            if r[0]:
                return r
            q = it[2][:3] if it[2] else None
            sub, sub_opt, sub_strict, sub_hard, sub_soft, ghead, gtl = r[1:]
            opt += sub_opt
            strict = strict and sub_strict
            if q is None:
                count += sub
            elif q[0] == "opt":
                count += sub
                opt += 1
                hard = True
            else:
                if sub_hard or (sub_soft and not (q[0] == "exact" and q[1] <= 8)):
                    return (True, count, opt, False, True, True, None, None)      # (a+)+ (a|b)* (.*a){12} (x{1,3}){2,}
                count += sub * (q[1] if q[0] == "exact" else 1)
                soft = True
                if q[0] in ("unb", "range"):
                    count += 1
                    strict = False                      # a repeated group is not one class
            hard = hard or sub_hard
            soft = soft or sub_soft
            if ghead is not None and _mandatory(q):
                sep = ghead
            if gtl is not None and q is not None and q[0] != "opt" and (sep is None or _cls_matches(gtl, sep[1], flags)):
                strict = False                          # the group repeats and its end can run into its start
            if q is None or (q[0] == "exact" and q[1] == 1):
                gtail = gtl
        else:
            kind, src, ch, q = it[0], it[1], it[2], it[3]
            if q and len(q) > 3:
                q = q[:3]
            if kind == "lit" and _mandatory(q) and not (q and q[0] == "unb"):
                sep = (src, ch)
            if q is not None:
                if q[0] == "opt":
                    opt += 1
                    hard = True
                elif q[0] in ("unb", "range"):
                    count += 1
                    hard = hard or q[0] == "unb"
                    soft = soft or q[0] == "range"
                    if kind == "any":
                        strict = False
                    else:
                        gtail = src
                else:
                    soft = True
        if first:
            head = sep
            first = False
        # what came just before: a class repeated without limit must be followed by a literal it cannot match
        if tail is not None:
            if kind_is_end(it):
                pass
            elif sep is None or _cls_matches(tail, sep[1], flags):
                strict = False
        tail = gtail
    return (False, count, opt, strict, hard, soft, head, tail)


def kind_is_end(it) -> bool:
    return it[0] == "anchor" and it[1] in ("$", "\\Z")


def _scan(p: str, flags: int = 0) -> tuple[bool, int]:
    """(risky, unbounded quantifier count) for a regex. Risky: longer than MAX_PATTERN, a quantified group that holds a
    quantifier or an alternation (but see below), a quantifier on a quantifier, a back-reference, a look-around or any (?
    group but (?:, huge repeat counts, a long run of optional parts, or more unbounded quantifiers (* + {n,} {n,m}) than
    are safe: up to 6 when each repeats one class or literal (never a bare .) and is followed by a literal that class
    cannot match, as in ^[0-9]+\\.[0-9]+@[a-z]+$ or [0-9]{1,3}(\\.[0-9]{1,3}){3}; otherwise 2. A group of only bounded
    repeats may itself be repeated up to 8 times."""
    if len(p) > MAX_PATTERN:
        return True, 0
    toks = _tokenize(p)
    tree = _tree(toks) if toks is not None else None
    if tree is None:
        return True, 0
    risky, count, opt, strict = _seq(tree, flags)[:4]
    if risky or opt > 8 or count > 6 or (count > 2 and not strict):
        return True, count
    return False, count


class SafeRx:
    """A compiled pattern that only ever looks at the first `cap` characters of what it is given."""
    __slots__ = ("cap", "literal", "rx")

    def __init__(self, rx, cap: int, literal: bool):
        self.rx, self.cap, self.literal = rx, cap, literal

    @property
    def pattern(self) -> str:
        return self.rx.pattern

    @property
    def groups(self) -> int:
        return self.rx.groups

    def search(self, s: str):
        return self.rx.search(s[:self.cap])

    def match(self, s: str):
        return self.rx.match(s[:self.cap])

    def fullmatch(self, s: str):
        return self.rx.fullmatch(s[:self.cap])

    def finditer(self, s: str):
        return self.rx.finditer(s[:self.cap])

    def findall(self, s: str):
        return self.rx.findall(s[:self.cap])

    def sub(self, repl, s: str, count: int = 0) -> str:
        return self.rx.sub(repl, s[:self.cap], count) + s[self.cap:]


@functools.lru_cache(maxsize=512)
def _compiled(pattern: str, flags: int) -> SafeRx:
    risky, unbounded = len(pattern) > MAX_PATTERN, 0
    if not risky:
        try:
            rx = re.compile(pattern, flags)              # a malformed pattern is an error, as it is for the real tool
        except (RecursionError, OverflowError, MemoryError):
            raise re.error("pattern too complex") from None
        risky, unbounded = _scan(pattern, flags)
    if risky:
        return SafeRx(re.compile(re.escape(pattern), flags), MAX_SUBJECT, True)
    return SafeRx(rx, MAX_SUBJECT if unbounded < 2 else 200, False)


def safe_regex(pattern: str, flags: int = 0) -> SafeRx:
    """The one door every visitor regex goes through. A risky pattern (see _scan) is matched as literal text; a pattern
    with two unbounded quantifiers sees only the first 200 characters of its subject, any other the first MAX_SUBJECT.
    Raises re.error for a pattern that does not parse, so the caller can answer as the real tool does."""
    return _compiled(str(pattern), flags)


def safe_search(pattern: str, subject: str):
    """re.search through safe_regex; None for no match and for a pattern that does not parse."""
    try:
        return safe_regex(pattern).search(subject)
    except re.error:
        return None


def regex_error_text(e: Exception) -> str:
    """What grep, sed, expr and friends say about a regex that does not parse."""
    msg = str(e).lower()
    if "missing )" in msg or "unterminated subpattern" in msg:
        return "Unmatched ( or \\("
    if "unbalanced parenthesis" in msg:
        return "Unmatched ) or \\)"
    if "unterminated character set" in msg:
        return "Unmatched [, [^, [:, [., or [="
    if "bad character range" in msg:
        return "Invalid range end"
    if "bad escape" in msg:
        return "Trailing backslash" if "end of pattern" in msg else "Invalid back reference"
    if "nothing to repeat" in msg or "multiple repeat" in msg:
        return "Invalid preceding regular expression"
    if "min repeat" in msg:
        return "Invalid content of \\{\\}"
    return "Invalid regular expression"


def bre_to_py(p: str) -> str:
    """A POSIX basic regex (what sed reads without -E) as the Python one that means the same: \\( \\) \\{ \\} \\| \\+ \\? are
    the operators, and a bare ( ) { } | + ? is just that character."""
    out: list[str] = []
    i, n = 0, len(p)
    while i < n:
        c = p[i]
        if c == "\\" and i + 1 < n:
            d = p[i + 1]
            out.append(d if d in "(){}|+?" else "\\b" if d in "<>" else c + d)
            i += 2
            continue
        if c == "[":                                      # a bracket expression is copied as it is
            j = i + 1
            if p[j:j + 1] == "^":
                j += 1
            if p[j:j + 1] == "]":
                j += 1
            while j < n and p[j] != "]":
                j += 1
            out.append(p[i:j + 1])
            i = j + 1
            continue
        out.append("\\" + c if c in "(){}|+?" else c)
        i += 1
    return "".join(out)


def _glob_cap(pat: str) -> tuple[str, int]:
    """A shell pattern with its runs of * folded and every * ? beyond MAX_WILD made literal: (pattern, wildcards kept)."""
    out: list[str] = []
    wild, i, n = 0, 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "[":
            j = i + 1
            if pat[j:j + 1] in ("!", "^"):
                j += 1
            if pat[j:j + 1] == "]":
                j += 1
            k = pat.find("]", j)
            if k < 0:
                out.append("[[]")
                i += 1
            else:
                out.append(pat[i:k + 1])
                i = k + 1
            continue
        if c == "*":
            while i + 1 < n and pat[i + 1] == "*":
                i += 1
        if c in "*?":
            wild += 1
            out.append(c if wild <= MAX_WILD else "[" + c + "]")
        else:
            out.append(c)
        i += 1
    return "".join(out), min(wild, MAX_WILD)


def _glob_prep(pat: str) -> tuple[str, int]:
    """(safe pattern, longest subject to match it against)."""
    pat, wild = _glob_cap(pat[:200])
    return pat, MAX_SUBJECT if wild <= 1 else 400


def safe_fnmatch(name: str, pat: str) -> bool:
    """fnmatch.fnmatchcase for a pattern the visitor wrote: at most MAX_WILD wildcards, a bounded subject."""
    pat, cap = _glob_prep(pat)
    return fnmatch.fnmatchcase(name[:cap], pat)


def glob_sub(val: str, pat: str, rep: str, all_: bool, sess=None) -> str:
    """${val/pat/rep} and ${val//pat/rep} for a pattern with wildcards: the longest match at each place, bounded."""
    pat, cap = _glob_prep(pat)
    head, tail = val[:cap], val[cap:]
    body = fnmatch.translate(pat)
    if body.endswith("\\Z"):
        body = body[:-2]
    rx = re.compile(body)
    star = "*" in pat
    out: list[str] = []
    i, n, calls = 0, len(head), 0
    while i < n:
        if i % 64 == 0 and out_of_time(sess):
            break
        m = rx.match(head, i)
        if m and m.end() > i:
            e = m.end()
            if star and e < n:                              # bash takes the longest match: look for a longer one
                for j in range(n, e, -1):
                    calls += 1
                    if calls > 3000:
                        break
                    if fnmatch.fnmatchcase(head[i:j], pat):
                        e = j
                        break
            out.append(rep)
            i = e
            if not all_:
                break
        else:
            out.append(head[i])
            i += 1
    out.append(head[i:])
    return "".join(out)[:MAX_RESULT] + tail


def _scan_to(s: str, i: int, stop: str) -> int:
    """Index of the first bare `stop` character at or after i, or -1."""
    sq = dq = False
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\" and not sq:
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and not dq:
            if c == "$" and s[i + 1:i + 2] in ("(", "{") and s[i + 1:i + 2]:
                e = _close(s, i + 2, s[i + 1], ")" if s[i + 1] == "(" else "}")
                if e > 0:
                    i = e + 1
                    continue
            if c == stop:
                return i
        i += 1
    return -1


def _split_bar(text: str) -> list[str]:
    parts, cur = [], []
    sq = dq = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and not sq:
            cur.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif c == "|" and not sq and not dq:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def _clause_end(s: str, r: int) -> tuple[int, int]:
    """Where the commands of one case clause stop, and where the next clause begins."""
    i, n = r, len(s)
    sq = dq = False
    depth = 0
    while i < n:
        c = s[i]
        if c == "\\" and not sq:
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and not dq:
            if c == "$" and s[i + 1:i + 2] in ("(", "{") and s[i + 1:i + 2]:
                e = _close(s, i + 2, s[i + 1], ")" if s[i + 1] == "(" else "}")
                if e > 0:
                    i = e + 1
                    continue
            elif c == "`":
                e = s.find("`", i + 1)
                if e > 0:
                    i = e + 1
                    continue
            if i == 0 or s[i - 1] in " \t\n;&|(":
                if s.startswith("case", i) and _CASE_HEAD.match(s, i):
                    depth += 1
                    i += 4
                    continue
                if s.startswith("esac", i) and _word_end(s, i + 4):
                    if depth == 0:
                        return i, i
                    depth -= 1
                    i += 4
                    continue
            if c == ";" and depth == 0 and s[i + 1:i + 2] in (";", "&") and s[i + 1:i + 2]:
                nxt = i + 2
                if s[i + 1] == ";" and s[nxt:nxt + 1] == "&":
                    nxt += 1
                return i, nxt
        i += 1
    return n, n


def case_parse(seg: str):
    """case WORD in pat) cmds ;; pat1|pat2) cmds ;; *) cmds ;; esac -> (WORD text, [([pattern text, ...], commands text)]),
    or None when it does not read as a case."""
    s = seg.strip()
    m = _CASE_HEAD.match(s)
    if not m:
        return None
    word = m.group(0)[4:].strip()
    word = word[:-2].rstrip()
    pos, n, clauses = m.end(), len(s), []
    while pos < n and len(clauses) < 50:
        while pos < n and (s[pos].isspace() or s[pos] == ";"):
            pos += 1
        if pos >= n or (s.startswith("esac", pos) and _word_end(s, pos + 4)):
            break
        p = pos + 1 if s[pos] == "(" else pos
        q = _scan_to(s, p, ")")
        if q < 0:
            return None
        end, nxt = _clause_end(s, q + 1)
        clauses.append((_split_bar(s[p:q]), s[q + 1:end].strip()))
        pos = max(nxt, q + 1)
    return word, clauses


# ---- [[ ... ]]

_UNARY = {"-z", "-n", "-e", "-a", "-f", "-d", "-r", "-w", "-x", "-s", "-L", "-h", "-b", "-c", "-p", "-S", "-t", "-g", "-u", "-k", "-O", "-G",
          "-N", "-v"}
_BINARY = {"==", "=", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-gt", "-le", "-ge", "-nt", "-ot", "-ef"}


def _dbl_word_end(s: str, i: int, rx: bool, depth: int) -> int:
    j, n = i, len(s)
    sq = dq = False
    par = 0
    while j < n:
        c = s[j]
        if c == "\\" and not sq:
            j += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and not dq:
            if c == "$" and s[j + 1:j + 2] in ("(", "{") and s[j + 1:j + 2]:
                e = _close(s, j + 2, s[j + 1], ")" if s[j + 1] == "(" else "}")
                if e > 0:
                    j = e + 1
                    continue
            if c in " \t\n" and par == 0:
                break
            if rx and c == "(":
                par += 1
            elif c == ")" and par > 0 and rx:
                par -= 1
            elif (c == ")" and depth > 0) or (not rx and (s.startswith("&&", j) or s.startswith("||", j))):
                break
        j += 1
    return max(min(j, n), i + 1)


def _dbl_lex(s: str) -> list[tuple[str, str]]:
    toks: list[tuple[str, str]] = []
    i, n, depth = 0, len(s), 0
    while i < n:
        c = s[i]
        if c in " \t\n":
            i += 1
            continue
        if s.startswith("&&", i) or s.startswith("||", i):
            toks.append(("op", s[i:i + 2]))
            i += 2
        elif c == "(":
            toks.append(("op", "("))
            depth += 1
            i += 1
        elif c == ")" and depth > 0:
            toks.append(("op", ")"))
            depth -= 1
            i += 1
        elif c == "!" and (i + 1 >= n or s[i + 1] in " \t("):
            toks.append(("op", "!"))
            i += 1
        else:
            j = _dbl_word_end(s, i, bool(toks) and toks[-1] == ("word", "=~"), depth)
            toks.append(("word", s[i:j]))
            i = j
        if len(toks) > 120:
            raise ValueError("too long")
    return toks


def dbl_test(text: str, sess, run: Callable[[str], str], fs: dict[str, Callable[[str], bool]], size: Callable[[str], int]) -> bool:
    """[[ expr ]]: && || ! ( ), == = != with a pattern on the right, =~ with a regex (sets BASH_REMATCH), -z -n -e -f -d and the
    number tests. Raises ValueError when it does not read."""
    toks = _dbl_lex(text)
    pos = 0

    def peek(k: int = 0) -> tuple[str | None, str | None]:
        return toks[pos + k] if pos + k < len(toks) else (None, None)

    def val(w: str) -> str:
        return literal(expand(w, sess, run, quote_results=True))

    def or_(live: bool) -> bool:
        nonlocal pos
        v = and_(live)
        while peek() == ("op", "||"):
            pos += 1
            r = and_(live and not v)
            v = v or r
        return v

    def and_(live: bool) -> bool:
        nonlocal pos
        v = not_(live)
        while peek() == ("op", "&&"):
            pos += 1
            r = not_(live and v)
            v = v and r
        return v

    def not_(live: bool) -> bool:
        nonlocal pos
        if peek() == ("op", "!"):
            pos += 1
            return not not_(live)
        return prim(live)

    def prim(live: bool) -> bool:
        nonlocal pos
        k, w = peek()
        if k == "op" and w == "(":
            pos += 1
            v = or_(live)
            if peek() != ("op", ")"):
                raise ValueError("expected )")
            pos += 1
            return v
        if k != "word":
            raise ValueError("expected a word")
        nk, nw = peek(1)
        if w in _UNARY and nk == "word" and not (peek(2)[0] == "word" and peek(2)[1] is not None and nw in _BINARY):
            pos += 2
            return unary(w, val(nw)) if live else False
        if nk == "word" and nw in _BINARY:
            tk, tw = peek(2)
            if tk != "word":
                raise ValueError("expected a word")
            pos += 3
            return binary(w, nw, tw) if live else False
        pos += 1
        return val(w) != "" if live else False

    def unary(op: str, v: str) -> bool:
        if op == "-z":
            return v == ""
        if op == "-n":
            return v != ""
        if op == "-v":
            return isset(v, sess)
        if op in ("-e", "-a"):
            return fs["exists"](v)
        if op == "-f":
            return fs["file"](v)
        if op == "-d":
            return fs["dir"](v)
        if op == "-r":
            return fs["read"](v)
        if op == "-w":
            return fs["write"](v)
        if op == "-x":
            return fs["exec"](v)
        if op == "-s":
            return fs["file"](v) and size(v) > 0
        if op in ("-O", "-G"):
            return fs["exists"](v)
        return False

    def binary(a_raw: str, op: str, b_raw: str) -> bool:
        a = val(a_raw)
        if op in ("==", "=", "!="):
            g = glob_of(expand(b_raw, sess, run, quote_results=True))
            hit = safe_fnmatch(a, g)
            return hit if op != "!=" else not hit
        if op == "=~":
            m = safe_search(regex_of(expand(b_raw, sess, run, quote_results=True)), a)
            if m is None:
                sess.arrays["BASH_REMATCH"] = {}
                return False
            if len(sess.arrays) < 20 or "BASH_REMATCH" in sess.arrays:
                sess.arrays["BASH_REMATCH"] = {0: m.group(0)[:200], **{k + 1: (g or "")[:200] for k, g in enumerate(m.groups()[:9])}}
            return True
        b = val(b_raw)
        if op in ("<", ">"):
            return a < b if op == "<" else a > b
        if op == "-ef":
            return a == b
        if op in ("-nt", "-ot"):
            return False
        x, y = _to_int(a), _to_int(b)
        return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-gt": x > y, "-le": x <= y, "-ge": x >= y}[op]

    result = or_(True)
    if pos != len(toks) or not toks:
        raise ValueError("syntax error")
    return result


# ---- what a word grows into: ~ {a,b} {1..5} and * ? [a-z]

_SPECIAL = re.compile(r"[{~*?\[]")
_WORD_OPS = set("<>|&;()")


def _raw_words(text: str) -> list[str]:
    words: list[str] = []
    cur: list[str] = []
    sq = dq = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\" and not sq and i + 1 < n:
            cur.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif c in " \t\n" and not sq and not dq:
            if cur:
                words.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    if cur:
        words.append("".join(cur))
    return words


def _bare(raw: str) -> list[tuple[str, bool]]:
    res: list[tuple[str, bool]] = []
    sq = dq = False
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == "\\" and not sq and i + 1 < n:
            res.append((raw[i + 1], True))
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        else:
            res.append((c, sq or dq))
        i += 1
    return res


def _has_glob(raw: str) -> bool:
    chars = _bare(raw)
    closes = [k for k, (c, q) in enumerate(chars) if c == "]" and not q]
    for k, (c, q) in enumerate(chars):
        if q:
            continue
        if c in "*?":
            return True
        if c == "[" and closes and closes[-1] > k + 1:
            return True
    return False


def _comma_split(s: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    sq = dq = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and not sq:
            cur.append(s[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif not sq and not dq:
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            elif c == "," and depth == 0:
                parts.append("".join(cur))
                cur = []
                i += 1
                continue
        cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def _range(inner: str) -> list[str] | None:
    """{1..5} {a..e} {01..10} {1..10..3}: at most MAX_WORDS of them, however wide the range says it is."""
    m = re.fullmatch(r"(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?", inner)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        step = abs(int(m.group(3) or 1)) or 1
        padded = any(len(g.lstrip("-")) > 1 and g.lstrip("-").startswith("0") for g in (m.group(1), m.group(2)))
        width = max(len(m.group(1)), len(m.group(2))) if padded else 0
        d = 1 if b >= a else -1
        seq, v = [], a
        while (v <= b if d > 0 else v >= b) and len(seq) < MAX_WORDS:
            seq.append(str(v).zfill(width) if width else str(v))
            v += d * step
        return seq
    m = re.fullmatch(r"([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?\d+))?", inner)
    if m:
        a, b = ord(m.group(1)), ord(m.group(2))
        step = abs(int(m.group(3) or 1)) or 1
        d = 1 if b >= a else -1
        return [chr(v) for v in range(a, b + d, d * step)][:MAX_WORDS]
    return None


def _brace(w: str, cap: int, depth: int = 0) -> list[str]:
    if depth > 12 or cap <= 0:
        return [w]
    n = len(w)
    i = 0
    sq = dq = False
    while i < n:
        c = w[i]
        if c == "\\" and not sq:
            i += 2
            continue
        if c == "'" and not dq:
            sq = not sq
        elif c == '"' and not sq:
            dq = not dq
        elif c == "{" and not sq and not dq and w[i - 1:i] != "$":
            end = _close(w, i + 1, "{", "}")
            if end > 0:
                inner = w[i + 1:end]
                alts = _comma_split(inner)
                rng = _range(inner) if len(alts) == 1 else None
                if len(alts) > 1 or rng:
                    pre, post = w[:i], w[end + 1:]
                    res: list[str] = []
                    for a in (rng if rng is not None else alts):
                        for item in _brace(pre + a + post, cap - len(res), depth + 1):
                            res.append(item)
                            if len(res) >= cap:
                                return res
                    return res
        i += 1
    return [w]


def _tilde(raw: str, sess) -> str:
    if not raw.startswith("~") or HOMES is None:
        return raw
    m = re.match(r"~([A-Za-z0-9_.-]*)(?=/|$)", raw)
    if not m:
        return raw
    home = HOMES(sess, m.group(1))
    return raw if home is None else quote(home) + raw[m.end():]


def _grow(w: str, sess) -> list[str]:
    if not _SPECIAL.search(w):
        return [w]
    if re.match(r"[A-Za-z_]\w*\+?=", w) or w in ("[", "]", "[[", "]]", "{", "}", "{}"):
        return [w]
    if any(ch in _WORD_OPS for ch, q in _bare(w) if not q):
        return [w]
    items = _brace(w, MAX_WORDS) if "{" in w else [w]
    res: list[str] = []
    for it in items:
        it = _tilde(it, sess)
        if GLOB is not None and _has_glob(it):
            hits = GLOB(sess, glob_of(it))
            if hits:
                res.extend(quote(h) for h in hits[:MAX_WORDS])
                continue
        res.append(it)
        if len(res) >= MAX_WORDS:
            break
    return res[:MAX_WORDS]


def words(text: str, sess) -> str:
    """Brace expansion, tilde expansion and pathname patterns on the unquoted words of an already expanded command text.
    Quoted words come back untouched, a pattern with no match stays as written, and no word grows past MAX_WORDS."""
    if not _SPECIAL.search(text):
        return text
    raw = _raw_words(text)
    out: list[str] = []
    for k, w in enumerate(raw):
        if w.startswith("#"):
            out.extend(raw[k:])
            break
        out.extend(_grow(w, sess))
    return " ".join(out)
