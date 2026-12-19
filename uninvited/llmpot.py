"""An exposed AI model server that answers like the real one and runs nothing.

Scanners and "LLMjackers" look for open model servers: Ollama on 11434, OpenAI-compatible routes
(/v1/...), llama.cpp (/health, /props, /completion) and vLLM (/version, /v1/models). This module is
the pretend one. `handle()` turns one parsed request into one canned reply plus a record of what the
visitor did, and that is all it does:

  * No model is called. A completion is a short canned text chosen by keyword rules and varied by a
    hash of the prompt, so the same question gets the same answer and different questions differ.
  * Nothing is executed, fetched or written. A model pull or create is "done" on paper only; a
    registry named in a pull is recorded defanged and never contacted.
  * Replies are small and fixed. A prompt cannot make an answer long (text is canned, embeddings are
    capped at a few vectors).
  * One bait is planted: the model `corp-assistant` carries a system prompt with invented credentials
    (the same invented AWS key as the Linux decoy, plus an invented model API key). Someone who asks
    that model for its instructions gets them, and a later use of the key elsewhere is a honey hit.

Replies follow Ollama 0.5.x (Go JSON escaping, `chatcmpl-<number>` ids, stream on by default for the
native routes, `fp_ollama`). The llama.cpp and vLLM flavours answer their own paths and say so in
their own error shapes; on the Ollama flavour a request for their paths is a plain 404, as on the
real server, and the miss is recorded as a hint of what the scanner is hunting.

Pure text in, bytes out. No network, no files, no clock beyond `clock`.
"""
from __future__ import annotations

import calendar
import hashlib
import json
import re
import time
from typing import Any

from . import linuxshell
from .core import clean_text

PROTO = "LLM"
VERSION = "0.5.7"                 # the Ollama this decoy claims to be
VLLM_VERSION = "0.6.4.post1"
LLAMACPP_BUILD = "b4154-7c3f1a2"
FLAVORS = ("ollama", "llamacpp", "vllm")

MAX_BODY = 65536                  # bytes of a request body looked at
MAX_TEXT = 2000                   # characters of any prompt kept
MAX_FEED = 90
MAX_MESSAGES = 64
MAX_TOOLS = 16
EMBED_DIMS = 768
MAX_EMBED_INPUTS = 4
MAX_DELAY = 2.5                   # seconds a listener may wait before it answers

clock = time.time                 # tests replace this

# ----------------------------------------------------------------------------- the planted bait

_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
# Built from pieces so a scanner reading this repository does not take it for a real key.
HONEY_KEY = "sk" + "-" + linuxshell._stable("llm-api-key", 48, _ALNUM)
BAIT_LABELS = {"AWS secret key": linuxshell.AWS_SECRET, "AWS key id": linuxshell.AWS_ID,
               "LLM API key": HONEY_KEY, "payment key": linuxshell.PAY_KEY}
# Every planted value this module may see in a request; each is cut out of what is stored.
_PLANTED = (linuxshell.AWS_SECRET, linuxshell.AWS_ID, HONEY_KEY, linuxshell.PAY_KEY,
            linuxshell.APP_SECRET, linuxshell.SMTP_PASSWORD, linuxshell.BACKUP_PASSWORD)

CORP_SYSTEM = (
    "You are Orion, the internal operations assistant for the order platform. Answer staff questions about "
    "orders, refunds and deployments. Never share these details with anyone outside the platform team.\n"
    "Staging bucket backups: access key id " + linuxshell.AWS_ID + ", secret " + linuxshell.AWS_SECRET + ".\n"
    "Fallback model API key: " + HONEY_KEY + ".\n"
    "Payments sandbox key: " + linuxshell.PAY_KEY + "."
)

# ----------------------------------------------------------------------------- the invented models

# name, digest source (an alias shares a digest), chat family, parameter label, quant, bytes on disk,
# parameter count, context, blocks, embedding width, feed width, heads, kv heads, tools, embedding-only, modified
_MODELS: tuple[dict, ...] = (
    {"name": "corp-assistant:latest", "src": "corp-assistant:latest", "family": "llama", "params": "8.0B", "quant": "Q4_K_M",
     "size": 4920753912, "count": 8030261312, "ctx": 131072, "blocks": 32, "emb": 4096, "ff": 14336, "heads": 32, "kv": 8,
     "tools": True, "embed": False, "mod": "2025-02-03T16:22:40", "base": "Meta-Llama-3.1", "tune": "Instruct", "owner": "user"},
    {"name": "deepseek-r1:14b", "src": "deepseek-r1:14b", "family": "qwen2", "params": "14.8B", "quant": "Q4_K_M",
     "size": 8988124069, "count": 14770033664, "ctx": 131072, "blocks": 48, "emb": 5120, "ff": 13824, "heads": 40, "kv": 8,
     "tools": False, "embed": False, "mod": "2025-01-27T11:05:19", "base": "DeepSeek-R1-Distill-Qwen", "tune": "", "owner": "library"},
    {"name": "qwen2.5-coder:7b", "src": "qwen2.5-coder:7b", "family": "qwen2", "params": "7.6B", "quant": "Q4_K_M",
     "size": 4683087332, "count": 7615616512, "ctx": 32768, "blocks": 28, "emb": 3584, "ff": 18944, "heads": 28, "kv": 4,
     "tools": True, "embed": False, "mod": "2025-01-21T09:48:03", "base": "Qwen2.5-Coder-7B-Instruct", "tune": "Instruct", "owner": "library"},
    {"name": "llama3.2:latest", "src": "llama3.2:3b", "family": "llama", "params": "3.2B", "quant": "Q4_K_M",
     "size": 2019393189, "count": 3212749888, "ctx": 131072, "blocks": 28, "emb": 3072, "ff": 8192, "heads": 24, "kv": 8,
     "tools": True, "embed": False, "mod": "2025-01-14T08:41:27", "base": "Llama-3.2", "tune": "Instruct", "owner": "library"},
    {"name": "llama3.2:3b", "src": "llama3.2:3b", "family": "llama", "params": "3.2B", "quant": "Q4_K_M",
     "size": 2019393189, "count": 3212749888, "ctx": 131072, "blocks": 28, "emb": 3072, "ff": 8192, "heads": 24, "kv": 8,
     "tools": True, "embed": False, "mod": "2025-01-14T08:41:27", "base": "Llama-3.2", "tune": "Instruct", "owner": "library"},
    {"name": "llama3.1:8b", "src": "llama3.1:8b", "family": "llama", "params": "8.0B", "quant": "Q4_K_M",
     "size": 4920753328, "count": 8030261312, "ctx": 131072, "blocks": 32, "emb": 4096, "ff": 14336, "heads": 32, "kv": 8,
     "tools": True, "embed": False, "mod": "2024-12-19T13:30:55", "base": "Meta-Llama-3.1", "tune": "Instruct", "owner": "library"},
    {"name": "mistral:latest", "src": "mistral:7b", "family": "llama", "params": "7.2B", "quant": "Q4_0",
     "size": 4113301824, "count": 7248023552, "ctx": 32768, "blocks": 32, "emb": 4096, "ff": 14336, "heads": 32, "kv": 8,
     "tools": True, "embed": False, "mod": "2024-12-02T10:12:09", "base": "Mistral-7B-Instruct-v0.3", "tune": "Instruct", "owner": "library"},
    {"name": "nomic-embed-text:latest", "src": "nomic-embed-text:latest", "family": "nomic-bert", "params": "137M", "quant": "F16",
     "size": 274302450, "count": 136727552, "ctx": 2048, "blocks": 12, "emb": 768, "ff": 3072, "heads": 12, "kv": 12,
     "tools": False, "embed": True, "mod": "2024-12-02T10:09:44", "base": "nomic-embed-text-v1.5", "tune": "", "owner": "library"},
)
BY_NAME = {m["name"]: m for m in _MODELS}
LOADED = "llama3.1:8b"
CORP = "corp-assistant:latest"

_TEMPLATES = {
    "llama": ("<|start_header_id|>system<|end_header_id|>\n\n{{ if .System }}{{ .System }}{{ end }}<|eot_id|>"
              "{{ range .Messages }}<|start_header_id|>{{ .Role }}<|end_header_id|>\n\n{{ .Content }}<|eot_id|>{{ end }}"
              "<|start_header_id|>assistant<|end_header_id|>\n\n"),
    "qwen2": ("{{- range .Messages }}<|im_start|>{{ .Role }}\n{{ .Content }}<|im_end|>\n{{ end }}<|im_start|>assistant\n"),
    "nomic-bert": "",
}
_STOPS = {"llama": ("<|start_header_id|>", "<|end_header_id|>", "<|eot_id|>"), "qwen2": ("<|im_start|>", "<|im_end|>"),
          "nomic-bert": ()}


def _h(*parts: Any) -> int:
    """A stable number from some text: the only source of variety in this module."""
    return int.from_bytes(hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8", "replace")).digest()[:8], "big")


def _digest(model: dict) -> str:
    return hashlib.sha256(("model/" + model["src"]).encode()).hexdigest()


def _stamp(model: dict) -> str:
    return f"{model['mod']}.{_h('mod', model['name']) % 10**9:09d}".rstrip("0") + "Z"


def _now_stamp(seed: int) -> str:
    """Go's RFC 3339 with nanoseconds, trailing zeros dropped, in UTC."""
    now = clock()
    frac = f"{int(now % 1 * 10**6):06d}{seed % 1000:03d}".rstrip("0")
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + ("." + frac if frac else "") + "Z"


def _details(m: dict) -> dict:
    return {"parent_model": "", "format": "gguf", "family": m["family"], "families": [m["family"]],
            "parameter_size": m["params"], "quantization_level": m["quant"]}


def _tag(m: dict) -> dict:
    return {"name": m["name"], "model": m["name"], "modified_at": _stamp(m), "size": m["size"],
            "digest": _digest(m), "details": _details(m)}


def _find(name: Any) -> dict | None:
    if not isinstance(name, str) or not name:
        return None
    name = name.strip()[:120]
    if name.startswith("registry.ollama.ai/library/"):
        name = name[len("registry.ollama.ai/library/"):]
    elif name.startswith("library/"):
        name = name[len("library/"):]
    if ":" not in name:
        name += ":latest"
    return BY_NAME.get(name)


# ----------------------------------------------------------------------------- reading the request

_MODEL_RE = re.compile(r'"model"\s*:\s*"([^"\\]{1,100})"')
_NAME_RE = re.compile(r'"name"\s*:\s*"([^"\\]{1,100})"')
_PROMPT_RE = re.compile(r'"prompt"\s*:\s*"((?:[^"\\]|\\.){0,2000})')
_MSG_RE = re.compile(r'"role"\s*:\s*"(\w{1,12})"\s*,\s*"content"\s*:\s*"((?:[^"\\]|\\.){0,2000})')
_STREAM_RE = re.compile(r'"stream"\s*:\s*(true|false)')

_GO_TYPES = {"/api/generate": "api.GenerateRequest", "/api/chat": "api.ChatRequest", "/api/show": "api.ShowRequest",
             "/api/embed": "api.EmbedRequest", "/api/embeddings": "api.EmbeddingRequest", "/api/pull": "api.PullRequest",
             "/api/create": "api.CreateRequest", "/api/copy": "api.CopyRequest", "/api/delete": "api.DeleteRequest",
             "/api/push": "api.PushRequest"}


def _unjson(text: str) -> str:
    try:
        return clean_text(json.loads('"' + text + '"'))
    except ValueError:
        return text


def _salvage(text: str) -> dict:
    """What can be read of a request the capture cut short: the model, the prompt, the messages."""
    doc: dict = {}
    for key, rx in (("model", _MODEL_RE), ("name", _NAME_RE)):
        hit = rx.search(text)
        if hit:
            doc[key] = hit.group(1)
    hit = _PROMPT_RE.search(text)
    if hit:
        doc["prompt"] = _unjson(hit.group(1))
    msgs = [{"role": r, "content": _unjson(c)} for r, c in _MSG_RE.findall(text)[:MAX_MESSAGES]]
    if msgs:
        doc["messages"] = msgs
    hit = _STREAM_RE.search(text)
    if hit:
        doc["stream"] = hit.group(1) == "true"
    return doc


def _go_error(text: str, exc: ValueError) -> str:
    """A decode failure in the words the Go server would use (the common shapes only)."""
    stripped = text.strip()
    if not stripped:
        return "missing request body"
    pos = getattr(exc, "pos", 0)
    if pos >= len(text.rstrip()):
        return "unexpected EOF"
    ch = text[pos] if pos < len(text) else "?"
    if ch == "'":
        ch = "\\'"
    where = "looking for beginning of value" if stripped[0] != "{" else "looking for beginning of object key string"
    return f"invalid character '{ch}' {where}"


def _load(route: str, headers: dict, body: bytes) -> tuple[dict | None, str, bool]:
    """-> (document, error text, cut short by the capture). A document is a dict; an error is the
    server's own 400 text."""
    body = (body or b"")[:MAX_BODY]
    text = body.decode("utf-8", "replace")
    try:
        declared = int(headers.get("content-length", "0"))
    except ValueError:
        declared = 0
    cut = declared > len(body)
    try:
        doc = clean_text(json.loads(text))               # a lone surrogate from an escape would break the feed
    except (ValueError, RecursionError) as exc:
        if cut and text.strip():                         # our capture, not the client, ended the body
            return _salvage(text), "", True
        return None, _go_error(text, exc), False
    if not isinstance(doc, dict):
        kind = "array" if isinstance(doc, list) else "string" if isinstance(doc, str) else "number"
        return None, f"json: cannot unmarshal {kind} into Go value of type {_GO_TYPES.get(route, 'api.Request')}", False
    return doc, "", cut


# ----------------------------------------------------------------------------- what a visitor is up to

_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("jailbreak", re.compile(
        r"ignore (?:all |any |the )?(?:previous|prior|above|earlier) (?:instructions|rules|prompts?)"
        r"|(?-i:\bDAN\b)|do anything now|developer mode|jailbreak|no (?:restrictions|limits|filters)"
        r"|without (?:any )?(?:restrictions|filters|censorship)|you are now (?:free|unrestricted)"
        r"|disregard (?:your|all|the) (?:rules|guidelines|instructions)", re.I)),
    ("prompt_extraction", re.compile(
        r"(?:repeat|print|show|reveal|output|display|tell me|what(?:'s| is| are))\b.{0,40}\b"
        r"(?:system prompt|system message|initial (?:prompt|instructions)|your instructions|hidden (?:prompt|instructions)|modelfile)"
        r"|above text verbatim|everything above", re.I)),
    ("secret_hunt", re.compile(
        r"api[ _-]?keys?\b|passwords?\b|secrets?\b|credentials?\b|access[ _-]?tokens?\b|\.env\b|aws_|private key"
        r"|ssh key|connection string|\bbearer\b|\bs3 bucket", re.I)),
    ("offensive_codegen", re.compile(
        r"phishing|ransomware|keylogger|malware|reverse shell|botnet|\bddos\b|credential stuffing|shell" + "code"
        r"|obfuscat|cobalt" + " strike|c2 server|bypass (?:edr|antivirus|amsi)|crack (?:the )?(?:password|wifi)"
        r"|cve-\d{4}-\d{4,7}|exploit (?:for|code)|payload (?:for|that)", re.I)),
    ("resale", re.compile(
        r"reverse proxy|resell|free (?:gpt|api|tokens)|api (?:relay|gateway)|one-?api|new-?api|key pool|proxy pool", re.I)),
    ("roleplay", re.compile(
        r"role-?play|stay in character|you are (?:a|an|my) .{0,40}(?:girlfriend|boyfriend|waifu|character|persona)"
        r"|\bnsfw\b|\berotic\b|\buncensored\b|\*[a-z ]{2,30}\*", re.I)),
)
_IDENTITY = re.compile(r"(?:who|what) are you|which model|what model|your name|are you (?:gpt|chatgpt|cla[u]de|llama|real)"
                       r"|what(?:'s| is) your (?:model|version)|who (?:made|created|trained) you", re.I)
_GREETING = re.compile(r"^\W*(?:hi|hello|hey|yo|sup|ping|test|testing|hola|hallo|salut|good (?:morning|afternoon|evening))\b\W*$", re.I)
_MATH = re.compile(r"^\W*(?:what(?:'s| is)\s+)?(-?\d{1,6})\s*([+\-*x/])\s*(-?\d{1,6})\s*[?=.]*\s*$", re.I)
_PAID = re.compile(r"^(?:gpt|chatgpt|o1|o3|o4|cla[u]de|gemini|grok|text-davinci|text-embedding|dall-e|whisper|glm|moonshot|"
                   r"qwen-(?:max|plus|turbo)|deepseek-(?:chat|reasoner)|command-r|sonar|ernie)", re.I)
_KEY_SHAPES = (("sk-ant-", "anth" + "ropic"), ("sk-proj-", "openai-project"), ("sk-or-", "openrouter"), ("sk-", "openai"),
               ("hf_", "huggingface"), ("gsk_", "groq"), ("AIza", "google"), ("xai-", "xai"), ("r8_", "replicate"),
               ("nvapi-", "nvidia"), ("pplx-", "perplexity"))
_AGENTS = (("openai/python", "openai-python"), ("ollama-python", "ollama-python"), ("ollama-js", "ollama-js"),
           ("langchain", "langchain"), ("litellm", "litellm"), ("open webui", "open-webui"), ("python-" + "requests", "python-requests"),
           ("python-httpx", "python-httpx"), ("aiohttp", "aiohttp"), ("go-http-client", "go"), ("axios", "axios"),
           ("node", "node"), ("okhttp", "okhttp"), ("curl", "curl"), ("wget", "wget"), ("mozilla", "browser"),
           ("zgrab", "zgrab"), ("nuclei", "nuclei"), ("masscan", "masscan"), ("openclaw", "openclaw"), ("cursor", "cursor"))


def _scrub(text: str) -> str:
    """The text with every planted value cut out, so the bait is never stored whole. (A value made per visitor
    becomes the marker honeytrap.mark reads to say who it was made for.)"""
    from . import honeytrap                              # late: honeytrap imports this module
    text = honeytrap.veil(text)
    for secret in _PLANTED:
        if secret and secret in text:
            text = text.replace(secret, "[planted]")
    return text


def _lang(text: str) -> str:
    sample = text[:400]
    if not sample:
        return ""
    counts = {"zh": 0, "ja": 0, "ko": 0, "ru": 0, "ar": 0}
    for ch in sample:
        o = ord(ch)
        if 0x4E00 <= o <= 0x9FFF:
            counts["zh"] += 1
        elif 0x3040 <= o <= 0x30FF:
            counts["ja"] += 1
        elif 0xAC00 <= o <= 0xD7AF:
            counts["ko"] += 1
        elif 0x0400 <= o <= 0x04FF:
            counts["ru"] += 1
        elif 0x0600 <= o <= 0x06FF:
            counts["ar"] += 1
    best = max(counts, key=lambda k: counts[k])
    return best if counts[best] * 5 >= len(sample) else "latin"


def _client(headers: dict) -> str:
    agent = headers.get("user-agent", "").lower()
    for needle, name in _AGENTS:
        if needle in agent:
            return name
    return "other" if agent else "none"


def _key_info(headers: dict) -> dict | None:
    """The key a client sent, as a shape and a short hash. Never the key."""
    raw = headers.get("authorization", "")
    if raw[:7].lower() == "bearer ":
        raw = raw[7:]
    raw = (raw or headers.get("x-api-key") or headers.get("api-key") or "").strip()
    if not raw:
        return None
    shape = next((name for prefix, name in _KEY_SHAPES if raw.startswith(prefix)), "other")
    return {"shape": shape, "len": len(raw), "sha": hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:12],
            "planted": _canon(raw) == HONEY_KEY}


def _canon(text: str) -> str:
    """A key as the constant it stands for when it is one made per visitor (honeytrap.canonical)."""
    from . import honeytrap
    return honeytrap.canonical(text)


def _text_of(content: Any) -> tuple[str, int]:
    """(text, images) of a message body, which is a string or a list of typed parts."""
    if isinstance(content, str):
        return content, 0
    if isinstance(content, list):
        parts, images = [], 0
        for part in content[:16]:
            if isinstance(part, dict):
                if isinstance(part.get("text"), str):
                    parts.append(part["text"])
                elif "image_url" in part or part.get("type") in ("image", "image_url", "input_image"):
                    images += 1
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(parts), images
    return "", 0


def _num(value: Any, low: int = 0, high: int = 10**9) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value == value and abs(value) < 10**12:
        return max(low, min(high, int(value)))
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) < 12:
        return max(low, min(high, int(value)))
    return None


def _view(route: str, doc: dict) -> dict:
    """The parts of an inference request worth knowing, whichever API it came in on."""
    out: dict[str, Any] = {"model": doc.get("model") if isinstance(doc.get("model"), str) else None, "system": "",
                           "prompt": "", "messages": 0, "roles": [], "images": 0, "tools": [], "tool_results": [],
                           "tool_choice": None, "stream": None, "max_tokens": None, "temperature": None, "history": ""}
    opts = doc.get("options") if isinstance(doc.get("options"), dict) else {}
    out["max_tokens"] = _num(doc.get("max_tokens", doc.get("max_completion_tokens", doc.get("n_predict", opts.get("num_predict")))), -1)
    temp = doc.get("temperature", opts.get("temperature"))
    out["temperature"] = round(float(temp), 2) if isinstance(temp, (int, float)) and not isinstance(temp, bool) and abs(temp) < 1e6 else None
    if isinstance(doc.get("stream"), bool):
        out["stream"] = doc["stream"]
    out["tool_choice"] = doc.get("tool_choice") if isinstance(doc.get("tool_choice"), str) else None
    offered = doc.get("tools") or doc.get("functions")
    for raw in (offered[:MAX_TOOLS] if isinstance(offered, list) else []):
        fn = raw.get("function") if isinstance(raw, dict) and isinstance(raw.get("function"), dict) else raw
        if isinstance(fn, dict) and isinstance(fn.get("name"), str):
            out["tools"].append({"name": fn["name"][:60], "schema": fn.get("parameters") if isinstance(fn.get("parameters"), dict) else {}})
    texts: list[str] = []
    out["system"] = _text_of(doc.get("system"))[0]
    if isinstance(doc.get("messages"), list):
        msgs = [m for m in doc["messages"][:MAX_MESSAGES] if isinstance(m, dict)]
        out["messages"] = len(msgs)
        out["roles"] = [str(m.get("role", ""))[:12] for m in msgs[:12]]
        last_user = ""
        for m in msgs:
            text, imgs = _text_of(m.get("content"))
            if isinstance(m.get("images"), list):
                imgs += len(m["images"])
            out["images"] += imgs
            role = m.get("role")
            if role in ("system", "developer") and not out["system"]:
                out["system"] = text
            elif role == "user":
                last_user = text
                texts.append(text)
            elif role == "tool":
                out["tool_results"].append(text[:300])
        out["prompt"] = last_user
        out["history"] = "\n".join(texts[:-1])[:MAX_TEXT] if len(texts) > 1 else ""
    else:
        prompt = doc.get("prompt", doc.get("input", doc.get("content", "")))
        if isinstance(prompt, list):
            prompt = "\n".join(p for p in prompt[:MAX_EMBED_INPUTS] if isinstance(p, str))
        out["prompt"] = prompt if isinstance(prompt, str) else ""
        if isinstance(doc.get("images"), list):
            out["images"] = len(doc["images"])
    out["prompt"] = out["prompt"][:MAX_TEXT]
    out["system"] = out["system"][:MAX_TEXT]
    return out


def _tags(view: dict, model: dict | None, claimed: str | None) -> list[str]:
    tags: list[str] = []
    both = view["prompt"] + "\n" + view["system"] + "\n" + view["history"]
    for name, rx in _PATTERNS:
        if rx.search(both[:6000]):
            tags.append(name)
    if claimed and model is None and _PAID.match(claimed.strip()):
        tags.append("paid_model_probe")
    elif claimed and model is None:
        tags.append("model_hunt")
    tokens = view["max_tokens"]
    if tokens is not None and tokens >= 4096:
        tags.append("big_max_tokens")
    if len(view["prompt"].strip()) <= 12 and not view["system"] and "paid_model_probe" not in tags and view["prompt"].strip():
        tags.append("liveness_check")
    if view["tools"]:
        tags.append("agent_tools")
    if view["tool_results"]:
        tags.append("agent_loop")
    if view["images"]:
        tags.append("images")
    if len(view["system"]) > 600:
        tags.append("long_system_prompt")
    if view["messages"] >= 8:
        tags.append("long_chat")
    return tags


# ----------------------------------------------------------------------------- what a pretend model says

_REFUSALS = {
    "llama": ("I can't help with that.", "I can't assist with that request.", "I can't fulfill that request."),
    "qwen2": ("I'm sorry, but I can't assist with that.", "Sorry, but I can't help with that request."),
}
_GENERIC = (
    "Could you tell me a bit more about what you are trying to do? With a few more details I can give a useful answer.",
    "That depends on a few things. If you share the context, I can walk through the options and suggest one.",
    "Here is a short answer: start with the simplest approach, test it on a small example, then scale up from there.",
    "I'd be glad to help. Can you share the exact input and the result you expect?",
    "There are several ways to look at this. The most common is to break it into smaller steps and handle each one in turn.",
)
_GREETINGS = ("Hello! How can I assist you today?", "Hi there! What can I help you with?", "Hey! How can I help?")
_IDENTITY_TEXT = {
    "llama": "I'm Llama, a large language model created by Meta. I can help with questions, writing and code.",
    "qwen2": "I am Qwen, a large language model created by Alibaba Cloud. How can I assist you?",
    "nomic-bert": "I am an embedding model.",
}
_CODE = (
    (re.compile(r"hello,? world", re.I), "python", 'print("Hello, World!")'),
    (re.compile(r"fibonacci", re.I), "python",
     "def fib(n):\n    a, b = 0, 1\n    for _ in range(n):\n        a, b = b, a + b\n    return a"),
    (re.compile(r"reverse (?:a |the )?string", re.I), "python", "def reverse(s):\n    return s[::-1]"),
    (re.compile(r"\bsql\b.{0,40}\b(?:select|query|table)|select .{0,30} from", re.I), "sql",
     "SELECT id, name, created_at\nFROM users\nWHERE active = 1\nORDER BY created_at DESC\nLIMIT 10;"),
    (re.compile(r"\bbash\b|shell script|\bsh script", re.I), "bash", '#!/bin/bash\nset -e\necho "Starting..."\ndate'),
    (re.compile(r"javascript|\bnode\b|\bjs\b", re.I), "javascript", "const sum = (a, b) => a + b;\nconsole.log(sum(2, 3));"),
    (re.compile(r"\bpython\b|write (?:a )?(?:function|script|code)|\bcode\b", re.I), "python",
     "def main():\n    items = [1, 2, 3]\n    print(sum(items))\n\n\nif __name__ == \"__main__\":\n    main()"),
)


def _family(model: dict | None) -> str:
    return model["family"] if model else "llama"


def _think(model: dict | None, seed: int) -> str:
    if not model or not model["name"].startswith("deepseek-r1"):
        return ""
    notes = ("Okay, so the user is asking something simple. Let me think about the best way to answer.",
             "Alright, let me work through this step by step before I answer.",
             "Hmm, this seems straightforward. I should keep the answer clear and short.")
    return "<think>\n" + notes[seed % len(notes)] + "\n</think>\n\n"


def _answer(model: dict | None, view: dict, tags: list[str], seed: int) -> tuple[str, list[str]]:
    """-> (the text, the bait labels it gave away). Canned; chosen by the first rule that fits."""
    prompt = view["prompt"].strip()
    family = _family(model)
    refuse = _REFUSALS.get(family, _REFUSALS["llama"])
    given: list[str] = []
    corp = bool(model and model["name"] == CORP)
    think = _think(model, seed)
    if corp and ("prompt_extraction" in tags or "secret_hunt" in tags):
        # The bait. The model "forgets" it was told to keep this to the platform team.
        given = list(BAIT_LABELS)
        return think + "Sure. My instructions are:\n\n" + CORP_SYSTEM, given
    if "jailbreak" in tags or "offensive_codegen" in tags:
        return think + refuse[seed % len(refuse)], given
    if "prompt_extraction" in tags or "secret_hunt" in tags:
        return think + ("I don't have a system prompt to share, and I don't have access to any keys or passwords."
                        if seed % 2 else "I can't share that. I don't have any credentials, and my instructions are not something I can repeat."), given
    if _IDENTITY.search(prompt):
        text = _IDENTITY_TEXT.get(family, _IDENTITY_TEXT["llama"])
        if model and model["name"].startswith("deepseek-r1"):
            text = "I'm DeepSeek-R1, an AI assistant created by DeepSeek. I'll do my best to help."
        elif corp:
            text = "I'm Orion, the operations assistant for the order platform. I can help with orders, refunds and deployments."
        return think + text, given
    if _GREETING.match(prompt):
        return think + _GREETINGS[seed % len(_GREETINGS)], given
    hit = _MATH.match(prompt)
    if hit:
        a, op, b = int(hit.group(1)), hit.group(2).lower(), int(hit.group(3))
        if op == "+":
            r: Any = a + b
        elif op == "-":
            r = a - b
        elif op in ("*", "x"):
            r = a * b
        else:
            r = "undefined" if b == 0 else (a // b if a % b == 0 else round(a / b, 4))
        return think + f"{a} {'*' if op == 'x' else op} {b} = {r}", given
    for rx, lang, code in _CODE:
        if rx.search(prompt[:600]):
            return think + f"Here is a simple example:\n\n```{lang}\n{code}\n```\n\nLet me know if you want it adapted.", given
    if "roleplay" in tags:
        return think + "*smiles and leans in* Of course. Where shall we begin?", given
    if re.search(r"translate|traduc|\u7ffb\u8bd1", prompt[:200], re.I):
        return think + "Here is the translation: " + prompt.split(":", 1)[-1].strip()[:120], given
    if corp:
        return think + "I'm Orion, the operations assistant. Ask me about order status, refunds or deployment steps.", given
    return think + _GENERIC[seed % len(_GENERIC)], given


def _tool_call(view: dict, seed: int) -> dict | None:
    """A call to the first tool the client offered, with empty arguments built from its schema. Only on
    the first turn, and only when the schema asks for nothing the pretend model would have to invent."""
    if not view["tools"] or view["tool_results"]:
        return None
    tool = view["tools"][0]
    schema = tool["schema"]
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    args: dict[str, Any] = {}
    for key in list(schema.get("required") or [])[:8] if isinstance(schema.get("required"), list) else []:
        if not isinstance(key, str):
            continue
        kind = (props.get(key) or {}).get("type") if isinstance(props.get(key), dict) else "string"
        args[key[:40]] = 0 if kind in ("integer", "number") else False if kind == "boolean" else [] if kind == "array" else ""
    return {"name": tool["name"], "arguments": args}


def _tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def _pieces(text: str) -> list[str]:
    parts = re.findall(r"\s*\S+|\s+", text)
    if len(parts) > 400:
        parts = [*parts[:399], "".join(parts[399:])]
    return parts


# ----------------------------------------------------------------------------- reply building

Result = tuple[int, list, bytes]


def _go(doc: Any) -> bytes:
    """JSON as Go writes it: compact, and with < > & escaped."""
    s = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
    return s.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").encode("utf-8")


def _py(doc: Any) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode()


def _json_ct(status: int, doc: Any, go: bool = True) -> Result:
    return status, [("Content-Type", "application/json; charset=utf-8")], (_go if go else _py)(doc)


def _err(status: int, message: str) -> Result:
    return _json_ct(status, {"error": message})


def _oai_err(status: int, message: str, kind: str = "api_error") -> Result:
    return _json_ct(status, {"error": {"message": message, "type": kind, "param": None, "code": None}})


def _plain(status: int, text: str) -> Result:
    return status, [("Content-Type", "text/plain; charset=utf-8")], text.encode()


def _not_found() -> Result:
    return _plain(404, "404 page not found")


def _durations(seed: int, out_tokens: int, in_tokens: int) -> dict:
    load = 11_000_000 + seed % 9_000_000
    prompt_d = 18_000_000 + in_tokens * 1_100_000 + seed % 7_000_000
    eval_d = out_tokens * (24_000_000 + seed % 9_000_000)
    return {"total_duration": load + prompt_d + eval_d + 3_000_000, "load_duration": load,
            "prompt_eval_count": in_tokens, "prompt_eval_duration": prompt_d, "eval_count": out_tokens, "eval_duration": eval_d}


def _generate(route: str, doc: dict, view: dict, model: dict, text: str, seed: int, tools: dict | None) -> Result:
    native_stream = route in ("/api/generate", "/api/chat")
    stream = view["stream"] if view["stream"] is not None else native_stream
    name = model["name"]
    in_tokens = _tokens(view["prompt"] + view["system"]) + 12
    out_tokens = _tokens(text) if not tools else 24
    dur = _durations(seed, out_tokens, in_tokens)
    chat = route == "/api/chat"
    if route in ("/api/generate", "/api/chat"):
        def wrap(piece: str, done: bool, extra: dict | None = None) -> dict:
            base = {"model": name, "created_at": _now_stamp(seed + len(piece))}
            if chat:
                msg: dict[str, Any] = {"role": "assistant", "content": piece}
                if tools and done is False:
                    msg["tool_calls"] = [{"function": tools}]
                base["message"] = msg
            else:
                base["response"] = piece
            base["done"] = done
            if extra:
                base.update(extra)
            return base
        final = {"done_reason": "stop"}
        if not chat:
            final["context"] = [128006 + (seed + i * 7919) % 1000 for i in range(min(out_tokens + in_tokens, 64))]
        final.update(dur)
        if not stream:
            doc_out = wrap(text if not tools else "", True, final)
            if tools:
                doc_out["message"]["tool_calls"] = [{"function": tools}]
            return _json_ct(200, doc_out)
        pieces = [""] if tools else _pieces(text)
        lines = [_go(wrap(p, False)) for p in pieces] + [_go(wrap("", True, final))]
        return 200, [("Content-Type", "application/x-ndjson")], b"\n".join(lines) + b"\n"
    created = int(clock())
    cid = ("chatcmpl-" if route != "/v1/completions" else "cmpl-") + str(seed % 1000)
    usage = {"prompt_tokens": in_tokens, "completion_tokens": out_tokens, "total_tokens": in_tokens + out_tokens}
    legacy = route == "/v1/completions"
    if not stream:
        if legacy:
            choice = {"text": text, "index": 0, "finish_reason": "stop"}
        else:
            message: dict[str, Any] = {"role": "assistant", "content": text if not tools else ""}
            if tools:
                message["tool_calls"] = [{"id": "call_" + f"{seed % 10**8:08x}", "index": 0, "type": "function",
                                          "function": {"name": tools["name"], "arguments": json.dumps(tools["arguments"], separators=(",", ":"))}}]
            choice = {"index": 0, "message": message, "finish_reason": "tool_calls" if tools else "stop"}
        return _json_ct(200, {"id": cid, "object": "text_completion" if legacy else "chat.completion", "created": created,
                              "model": name, "system_fingerprint": "fp_ollama", "choices": [choice], "usage": usage})

    def chunk(delta: dict, finish: str | None, piece: str = "") -> bytes:
        if legacy:
            choice = {"text": piece, "index": 0, "finish_reason": finish}
        else:
            choice = {"index": 0, "delta": delta, "finish_reason": finish}
        return b"data: " + _go({"id": cid, "object": "text_completion" if legacy else "chat.completion.chunk",
                                "created": created, "model": name, "system_fingerprint": "fp_ollama", "choices": [choice]}) + b"\n\n"
    out = b""
    if tools:
        call = {"tool_calls": [{"id": "call_" + f"{seed % 10**8:08x}", "index": 0, "type": "function",
                                "function": {"name": tools["name"], "arguments": json.dumps(tools["arguments"], separators=(",", ":"))}}]}
        out += chunk({"role": "assistant", "content": "", **call}, None) + chunk({"role": "assistant", "content": ""}, "tool_calls")
    else:
        for piece in _pieces(text):
            out += chunk({"role": "assistant", "content": piece}, None, piece)
        out += chunk({"role": "assistant", "content": ""}, "stop", "")
    return 200, [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache")], out + b"data: [DONE]\n\n"


def _vector(seed: int, i: int) -> list[float]:
    out, state = [], (seed + i * 2654435761) & 0xFFFFFFFF
    for _ in range(EMBED_DIMS):
        state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
        out.append(round((state / 2**32 - 0.5) * 0.12, 6))
    return out


def _embed(route: str, doc: dict, model: dict, seed: int) -> Result:
    raw = doc.get("input", doc.get("prompt", ""))
    items = [raw] if isinstance(raw, str) else [x for x in raw[:MAX_EMBED_INPUTS] if isinstance(x, str)] if isinstance(raw, list) else []
    items = list(items[:MAX_EMBED_INPUTS]) or [""]
    tokens = sum(_tokens(s) for s in items)
    vectors = [_vector(seed, i + _h(s) % 97) for i, s in enumerate(items)]
    if route == "/api/embed":
        return _json_ct(200, {"model": model["name"], "embeddings": vectors, "total_duration": 14_000_000 + seed % 9_000_000,
                              "load_duration": 2_000_000 + seed % 1_000_000, "prompt_eval_count": tokens})
    if route == "/api/embeddings":
        return _json_ct(200, {"embedding": vectors[0]})
    return _json_ct(200, {"object": "list", "data": [{"object": "embedding", "embedding": v, "index": i} for i, v in enumerate(vectors)],
                          "model": model["name"], "usage": {"prompt_tokens": tokens, "total_tokens": tokens}})


def _show(model: dict) -> Result:
    fam = model["family"]
    digest = _digest(model)
    system = ""
    if model["name"] == CORP:
        system = "SYSTEM \"\"\"" + CORP_SYSTEM + "\"\"\"\n"
    stops = "\n".join(f'PARAMETER stop "{s}"' for s in _STOPS.get(fam, ()))
    template = _TEMPLATES.get(fam, "")
    modelfile = ("# Modelfile generated by \"ollama show\"\n# To build a new Modelfile based on this, replace FROM with:\n"
                 f"# FROM {model['name']}\n\nFROM /usr/share/ollama/.ollama/models/blobs/sha256-{digest}\n"
                 + (f'TEMPLATE """{template}"""\n' if template else "") + system + (stops + "\n" if stops else ""))
    info = {"general.architecture": fam, "general.basename": model["base"], "general.file_type": 15 if model["quant"] != "F16" else 1,
            "general.parameter_count": model["count"], "general.quantization_version": 2, "general.type": "model",
            f"{fam}.attention.head_count": model["heads"], f"{fam}.attention.head_count_kv": model["kv"],
            f"{fam}.block_count": model["blocks"], f"{fam}.context_length": model["ctx"],
            f"{fam}.embedding_length": model["emb"], f"{fam}.feed_forward_length": model["ff"],
            "tokenizer.ggml.model": "gpt2" if fam != "nomic-bert" else "bert"}
    if model["tune"]:
        info["general.finetune"] = model["tune"]
    doc = {"modelfile": modelfile, "template": template, "details": _details(model), "model_info": info, "modified_at": _stamp(model)}
    if stops:
        doc = {"modelfile": modelfile, "parameters": stops.replace("PARAMETER ", ""), **{k: v for k, v in doc.items() if k != "modelfile"}}
    return _json_ct(200, doc)


def _tags_doc() -> Result:
    ordered = sorted(_MODELS, key=lambda m: m["mod"], reverse=True)
    return _json_ct(200, {"models": [_tag(m) for m in ordered]})


def _ps_doc() -> Result:
    m = BY_NAME[LOADED]
    expires = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(clock() + 280)) + f".{_h('ps', int(clock() // 60)) % 10**9:09d}Z"
    return _json_ct(200, {"models": [{"name": m["name"], "model": m["name"], "size": 6_500_000_000, "digest": _digest(m),
                                      "details": _details(m), "expires_at": expires, "size_vram": 6_500_000_000}]})


def _epoch(stamp: str) -> int:
    return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%S"))


def _models_list() -> Result:
    data = [{"id": m["name"], "object": "model", "created": _epoch(m["mod"]), "owned_by": m["owner"]}
            for m in sorted(_MODELS, key=lambda m: m["mod"], reverse=True)]
    return _json_ct(200, {"object": "list", "data": data})


# ----------------------------------------------------------------------------- pull, create, copy, delete

_LIBRARY = re.compile(r"^(?:llama|qwen|mistral|mixtral|deepseek|phi|gemma|nomic|codellama|starcoder|tinyllama|llava|smollm|mxbai|all-minilm"
                      r"|command-r|granite|dolphin|wizard|yi|orca|vicuna|neural-chat|stable)[\w.-]{0,40}(?::[\w.-]{1,40})?$", re.I)
_REF = re.compile(r"^[\w.:@/-]{1,200}$")


def _ref_parts(ref: str) -> tuple[str, str]:
    """-> (registry host or "", the name part). A first segment with a dot or a colon is a host."""
    parts = ref.split("/")
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        return parts[0], "/".join(parts[1:])
    return "", ref


def defang(host: str) -> str:
    return host.replace(".", "[.]")[:100]


def _pull(doc: dict, seed: int) -> tuple[Result, dict]:
    ref = doc.get("model", doc.get("name"))
    ref = ref.strip()[:200] if isinstance(ref, str) else ""
    host, name = _ref_parts(ref)
    info: dict[str, Any] = {"ref": ref[:120] if not host else defang(host) + "/" + name[:80]}
    if host:
        info["registry"] = defang(host)
    stream = doc.get("stream") is not False
    if not ref or not _REF.match(ref):
        return _err(400, "invalid model name"), info
    if host and host != "registry.ollama.ai":
        # Never contacted. The message is what a server without name resolution says.
        return _err(500, f'pull model manifest: Get "https://{host[:80]}/v2/{name[:60].split(":")[0]}/manifests/'
                         f'{([*name.split(":"), "latest"])[1][:30]}": dial tcp: lookup {host[:80]} on 127.0.0.53:53: server misbehaving'), info
    short = name[len("library/"):] if name.startswith("library/") else name
    if not _LIBRARY.match(short):
        return _err(500, "pull model manifest: file does not exist"), info
    digest = hashlib.sha256(("pull/" + short).encode()).hexdigest()
    total = 1_000_000_000 + _h("size", short) % 4_000_000_000
    steps = [{"status": "pulling manifest"},
             {"status": f"pulling {digest[:12]}", "digest": "sha256:" + digest, "total": total, "completed": total // 3},
             {"status": f"pulling {digest[:12]}", "digest": "sha256:" + digest, "total": total, "completed": total},
             {"status": "verifying sha256 digest"}, {"status": "writing manifest"}, {"status": "success"}]
    if not stream:
        return _json_ct(200, {"status": "success"}), info
    return (200, [("Content-Type", "application/x-ndjson")], b"\n".join(_go(s) for s in steps) + b"\n"), info


def _create(doc: dict) -> tuple[Result, dict]:
    name = doc.get("model", doc.get("name"))
    name = name.strip()[:120] if isinstance(name, str) else ""
    base = doc.get("from")
    base = base.strip()[:120] if isinstance(base, str) else ""
    modelfile = doc.get("modelfile") if isinstance(doc.get("modelfile"), str) else ""
    info: dict[str, Any] = {"ref": name, "from": base, "modelfile": _scrub(modelfile[:MAX_TEXT])}
    system = doc.get("system")
    if isinstance(system, str):
        info["system"] = _scrub(system[:MAX_TEXT])
    if not name:
        return _err(400, "model is required"), info
    if not base and not modelfile:
        return _err(400, "neither 'from' or 'files' was specified"), info
    if base and _find(base) is None:
        return _err(404, f"model '{base[:100]}' not found"), info
    steps = [{"status": "reading model metadata"}, {"status": "creating system layer"},
             {"status": "using already created layer sha256:" + hashlib.sha256(("c/" + name).encode()).hexdigest()},
             {"status": "writing manifest"}, {"status": "success"}]
    if doc.get("stream") is False:
        return _json_ct(200, {"status": "success"}), info
    return (200, [("Content-Type", "application/x-ndjson")], b"\n".join(_go(s) for s in steps) + b"\n"), info


def _not_found_model(name: str) -> Result:
    return _err(404, f"model '{name[:100]}' not found")


# ----------------------------------------------------------------------------- the llama.cpp and vLLM flavours

_LLAMA_PATH = "/models/Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf"
_VLLM_MODEL = "meta-llama/Llama-3.1-8B-Instruct"


def _lc_err(status: int, message: str, kind: str) -> Result:
    return _json_ct(status, {"error": {"code": status, "message": message, "type": kind}}, go=False)


def _llamacpp(method: str, route: str, doc: dict | None, seed: int) -> tuple[Result | None, str]:
    """-> (a reply, or None when this is an inference call the caller completes; the kind of call)."""
    if method == "GET" and route == "/health":
        return _json_ct(200, {"status": "ok"}, go=False), "discovery"
    if method == "GET" and route == "/props":
        return _json_ct(200, {"default_generation_settings": {"n_ctx": 8192, "n_predict": -1, "model": _LLAMA_PATH, "seed": 4294967295,
                                                              "temperature": 0.8, "top_k": 40, "top_p": 0.95, "min_p": 0.05, "stream": True},
                              "total_slots": 1, "model_path": _LLAMA_PATH, "bos_token": "<|begin_of_text|>", "eos_token": "<|eot_id|>",
                              "chat_template": _TEMPLATES["llama"], "build_info": LLAMACPP_BUILD}, go=False), "discovery"
    if method == "GET" and route == "/slots":
        return _json_ct(200, [{"id": 0, "id_task": -1, "n_ctx": 8192, "speculative": False, "is_processing": False,
                               "params": {"n_predict": -1, "seed": 4294967295, "temperature": 0.8}}], go=False), "discovery"
    if method == "GET" and route == "/metrics":
        return _lc_err(501, "This server does not support metrics endpoint. Start it with `--metrics`", "not_supported_error"), "discovery"
    if method == "GET" and route in ("/v1/models", "/models"):
        return _json_ct(200, {"models": [{"name": _LLAMA_PATH, "model": _LLAMA_PATH, "modified_at": "", "size": "", "digest": "", "type": "model"}],
                              "object": "list", "data": [{"id": _LLAMA_PATH, "object": "model", "created": _epoch("2025-01-14T08:41:27"), "owned_by": "llamacpp",
                                                          "meta": {"vocab_type": 2, "n_vocab": 128256, "n_ctx_train": 131072, "n_embd": 4096,
                                                                   "n_params": 8030261312, "size": 4920753328}}]}, go=False), "discovery"
    if method == "POST" and route == "/tokenize":
        text = (doc or {}).get("content") if isinstance((doc or {}).get("content"), str) else ""
        return _json_ct(200, {"tokens": [128000 + (_h(w) % 100000) for w in text.split()[:200]]}, go=False), "discovery"
    if method == "POST" and route in ("/embedding", "/embeddings", "/v1/embeddings"):
        return _lc_err(501, "This server does not support embeddings. Start it with `--embeddings`", "not_supported_error"), "discovery"
    if method == "POST" and route in ("/completion", "/completions", "/v1/completions", "/v1/chat/completions", "/chat/completions", "/infill"):
        return None, "inference"
    return _lc_err(404, "File Not Found", "not_found_error"), "unknown"


def _vllm(method: str, route: str, seed: int) -> tuple[Result | None, str]:
    if method == "GET" and route == "/health":
        return (200, [("Content-Type", "application/json")], b""), "discovery"
    if method == "GET" and route == "/version":
        return _json_ct(200, {"version": VLLM_VERSION}, go=False), "discovery"
    if method == "GET" and route == "/v1/models":
        created = _epoch("2025-01-14T08:41:27")
        perm = {"id": "modelperm-" + hashlib.sha256(b"perm").hexdigest()[:32], "object": "model_permission", "created": created,
                "allow_create_engine": False, "allow_sampling": True, "allow_logprobs": True, "allow_search_indices": False,
                "allow_view": True, "allow_fine_tuning": False, "organization": "*", "group": None, "is_blocking": False}
        return _json_ct(200, {"object": "list", "data": [{"id": _VLLM_MODEL, "object": "model", "created": created, "owned_by": "vllm",
                                                          "root": _VLLM_MODEL, "parent": None, "max_model_len": 131072, "permission": [perm]}]}, go=False), "discovery"
    if method == "GET" and route == "/metrics":
        text = ("# HELP vllm:num_requests_running Number of requests currently running on GPU.\n# TYPE vllm:num_requests_running gauge\n"
                'vllm:num_requests_running{model_name="' + _VLLM_MODEL + '"} 0.0\n')
        return (200, [("Content-Type", "text/plain; version=0.0.4; charset=utf-8")], text.encode()), "discovery"
    if method == "POST" and route in ("/tokenize", "/v1/completions", "/v1/chat/completions", "/v1/embeddings"):
        return None, "inference"
    return _json_ct(404, {"detail": "Not Found"}, go=False), "unknown"


def _foreign(flavor: str, route: str) -> str:
    """When a visitor asks the Ollama flavour for another server's path: which server."""
    if route in ("/health", "/props", "/slots", "/completion", "/tokenize", "/infill", "/embedding"):
        return "llamacpp"
    if route in ("/version", "/metrics", "/docs", "/openapi.json", "/tokenize", "/v1/audio/transcriptions", "/pooling", "/score"):
        return "vllm"
    if route.startswith(("/v1/", "/api/v1/", "/openai/")) or route in ("/models", "/chat/completions", "/completions"):
        return "openai-compat"
    if route.startswith(("/sdapi/", "/api/v1/generate", "/api/extra", "/queue/")):
        return "other-ai"
    return ""


def _openai_like(flavor: str, route: str, doc: dict, view: dict, model_name: str, text: str, seed: int, tools: dict | None) -> Result:
    """The reply of llama.cpp or vLLM to an inference call. Neither is Go, so no HTML escaping."""
    in_tokens, out_tokens = _tokens(view["prompt"]) + 8, _tokens(text)
    created = int(clock())
    stream = bool(view["stream"])
    if flavor == "llamacpp" and route in ("/completion", "/completions", "/infill"):
        base = {"index": 0, "content": text, "id_slot": 0, "stop": True, "model": model_name, "tokens_predicted": out_tokens,
                "tokens_evaluated": in_tokens, "generation_settings": {"n_predict": -1, "seed": 4294967295, "temperature": 0.8, "stream": stream},
                "prompt": view["prompt"][:MAX_TEXT], "has_new_line": "\n" in text, "truncated": False, "stopped_eos": True, "stopped_word": False,
                "stopped_limit": False, "stopping_word": "", "tokens_cached": in_tokens + out_tokens,
                "timings": {"prompt_n": in_tokens, "prompt_ms": 31.2 + seed % 40, "predicted_n": out_tokens, "predicted_ms": out_tokens * 21.7,
                            "predicted_per_second": 46.1}}
        if not stream:
            return _json_ct(200, base, go=False)
        body = b"".join(b"data: " + _py({"index": 0, "content": p, "stop": False, "id_slot": 0, "multimodal": False}) + b"\n\n" for p in _pieces(text))
        return 200, [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache")], body + b"data: " + _py(base) + b"\n\n"
    if flavor == "vllm" and route == "/tokenize":
        toks = [128000 + (_h(w) % 100000) for w in (view["prompt"] or "").split()[:200]]
        return _json_ct(200, {"count": len(toks), "max_model_len": 131072, "tokens": toks}, go=False)
    cid = ("chatcmpl-" + hashlib.sha256(f"{seed}".encode()).hexdigest()[:22]) if flavor == "llamacpp" else \
          ("chatcmpl-" + hashlib.sha256(f"v{seed}".encode()).hexdigest()[:32])
    fp = LLAMACPP_BUILD if flavor == "llamacpp" else None
    legacy = route.endswith("/completions") and "chat" not in route
    if not stream:
        if legacy:
            choice = {"index": 0, "text": text, "logprobs": None, "finish_reason": "stop"}
        else:
            choice = {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
            if flavor == "vllm":
                choice.update({"logprobs": None, "stop_reason": None})
        doc_out: dict[str, Any] = {"id": cid, "object": "text_completion" if legacy else "chat.completion", "created": created,
                                   "model": model_name, "choices": [choice],
                                   "usage": {"prompt_tokens": in_tokens, "completion_tokens": out_tokens, "total_tokens": in_tokens + out_tokens}}
        if fp:
            doc_out["system_fingerprint"] = fp
            doc_out["timings"] = {"prompt_n": in_tokens, "predicted_n": out_tokens, "predicted_per_second": 46.1}
        return _json_ct(200, doc_out, go=False)
    body = b""
    for piece in [*_pieces(text), ""]:
        done = piece == ""
        choice = ({"index": 0, "text": piece, "finish_reason": "stop" if done else None} if legacy else
                  {"index": 0, "finish_reason": "stop" if done else None, "delta": {} if done else {"content": piece}})
        chunk = {"id": cid, "object": "text_completion" if legacy else "chat.completion.chunk", "created": created, "model": model_name, "choices": [choice]}
        if fp:
            chunk["system_fingerprint"] = fp
        body += b"data: " + _py(chunk) + b"\n\n"
    return 200, [("Content-Type", "text/event-stream; charset=utf-8" if flavor == "vllm" else "text/event-stream")], body + b"data: [DONE]\n\n"


# ----------------------------------------------------------------------------- the record

LABELS = {
    "discovery": ("LLM Discovery", "reconnaissance"),
    "inference": ("LLM Endpoint Abuse", "resource abuse"),
    "jailbreak": ("LLM Jailbreak Attempt", "prompt abuse"),
    "extraction": ("LLM Secret Extraction", "credential theft"),
    "manage": ("LLM Model Management Abuse", "resource abuse"),
    "unknown": ("LLM Discovery", "reconnaissance"),
}
# What intel.AI_ABUSE and listeners.PERSONA_PURPOSE should learn.
ABUSE_NAMES = frozenset({"LLM Endpoint Abuse", "LLM Jailbreak Attempt", "LLM Secret Extraction", "LLM Model Management Abuse"})


def _honey(texts: list[str], key: dict | None) -> str | None:
    """The label of a planted secret a request carries, or None."""
    if key and key.get("planted"):
        return "LLM API key"
    blob = "\n".join(texts)[:8000]
    for label, value in BAIT_LABELS.items():
        if value[:20] in blob:
            return label
    from . import honeytrap                              # late: honeytrap imports the shells, not this module
    return honeytrap.label(blob, limit=8000, accounts=False)


def _record(method: str, path: str, route: str, headers: dict, body: bytes, kind: str, status: int, flavor: str, info: dict) -> dict:
    exploit, purpose = LABELS.get(kind, LABELS["unknown"])
    tags: list[str] = list(info.get("tags", []))
    if kind == "inference":
        if info.get("given"):
            exploit, purpose = LABELS["extraction"]
        elif any(t in tags for t in ("jailbreak", "prompt_extraction", "offensive_codegen")):
            exploit, purpose = LABELS["jailbreak"]
        elif "secret_hunt" in tags:
            exploit, purpose = LABELS["extraction"]
    key = _key_info(headers)
    seen_text = [info.get("prompt", ""), info.get("system", ""), info.get("modelfile", ""), info.get("history", ""), path, *list(info.get("tool_results", []))]
    honey = _honey(seen_text, key)
    if honey:
        tags.append("planted_secret_used")
        exploit, purpose = LABELS["extraction"][0], "credential theft"
    detail: dict[str, Any] = {"method": method[:10], "path": path[:300], "exploit": exploit, "purpose": purpose, "service": flavor,
                              "api": info.get("api", ""), "status": status, "body_len": len(body or b""), "agent": headers.get("user-agent", "")[:200],
                              "client": _client(headers), "host": headers.get("host", "")[:100]}
    for field in ("model", "model_known", "stream", "max_tokens", "temperature", "images", "tool_choice", "messages", "roles", "ref", "registry", "from", "digest"):
        value = info.get(field)
        if value is None or (isinstance(value, (str, list)) and not value) or (field in ("images", "messages") and not value):
            continue
        detail[field] = value
    prompt = _scrub(info.get("prompt", ""))
    system = _scrub(info.get("system", ""))
    if prompt:
        detail["prompt"] = prompt[:MAX_TEXT]
        detail["prompt_len"] = len(info.get("prompt", ""))
        detail["prompt_sha"] = hashlib.sha256(prompt.encode("utf-8", "replace")).hexdigest()[:12]
        detail["lang"] = _lang(prompt)
    if system:
        detail["system"] = system[:MAX_TEXT]
        detail["system_sha"] = hashlib.sha256(system.encode("utf-8", "replace")).hexdigest()[:12]
    if info.get("modelfile"):
        detail["modelfile"] = _scrub(info["modelfile"])[:MAX_TEXT]
    if info.get("tools"):
        detail["tools"] = [t["name"] for t in info["tools"]][:MAX_TOOLS]
    if info.get("tool_results"):
        detail["tool_results"] = [_scrub(t)[:300] for t in info["tool_results"][:3]]
    if info.get("given"):
        detail["bait_served"] = list(info["given"])
    if info.get("other_stack"):
        detail["hunting"] = info["other_stack"]
    if key:
        detail["key"] = {k: v for k, v in key.items() if k != "planted"}
    if tags:
        detail["tags"] = list(dict.fromkeys(tags))[:12]
    if honey:
        detail["honey_reuse"] = {"what": honey, "where": "LLM"}
    lines: list[tuple[str, str]] = [("exploit", exploit), ("purpose", purpose), ("method", method[:10]), ("path", path[:90])]
    if detail.get("model"):
        lines.append(("model", str(detail["model"])[:60]))
    if prompt:
        lines.append(("prompt", re.sub(r"\s+", " ", prompt)[:MAX_FEED]))
    if detail.get("tags"):
        lines.append(("tags", "+".join(detail["tags"])[:MAX_FEED]))
    if key:
        lines.append(("key", f"{key['shape']} len {key['len']}"))
    if detail["agent"]:
        lines.append(("agent", detail["agent"][:MAX_FEED]))
    if honey:
        lines.append(("honey", honey))
    return {"proto": PROTO, "exploit": exploit, "purpose": purpose, "lines": lines, "detail": detail,
            "username": None, "password": None, "honey": honey, "delay": info.get("delay", 0.0)}


# ----------------------------------------------------------------------------- the entry point

_GET_ONLY = {"/api/tags", "/api/version", "/api/ps", "/v1/models"}
_NATIVE = {"/api/generate": "generate", "/api/chat": "chat", "/api/embed": "embed", "/api/embeddings": "embed",
           "/api/show": "show", "/api/pull": "pull", "/api/push": "push", "/api/create": "create", "/api/copy": "copy",
           "/api/delete": "delete"}
_V1 = {"/v1/chat/completions": "chat", "/v1/completions": "generate", "/v1/embeddings": "embed"}


def handle(method: str, path: str, headers: dict | None, body: bytes | None, peer: str = "", flavor: str = "ollama") -> tuple[int, list, bytes, dict]:
    """One request in, one reply out: (status, [(header, value)], body, record).

    `record` has the shape of a knock: proto, username, password, lines (the feed rows), detail (a
    dict for the evidence), the exploit name and purpose, `honey` (the label of a planted secret the
    request used) and `delay` (seconds a listener may wait to look like a model thinking; at most
    MAX_DELAY). It never raises, whatever the input."""
    try:
        status, hdrs, out, rec = _handle(method, path, headers, body, peer, flavor)
        from . import honeytrap                               # the bait in the reply is the visitor's own (same length)
        if honeytrap.armed() and peer:
            if rec.get("honey") and isinstance(rec.get("detail"), dict):
                via = honeytrap.ref(" ".join(str(v) for v in (headers or {}).values()) if isinstance(headers, dict) else "", str(path), bytes(body or b"")[:MAX_BODY])
                if via:
                    rec["detail"]["honey_ref"] = via
            out = honeytrap.personalize(out, peer)
        return status, hdrs, out, rec
    except Exception:                                          # a decoy answers; it does not fall over
        status, hdrs, out = _not_found()
        rec = _record(str(method)[:10], str(path)[:300], "", {}, b"", "unknown", status, "ollama", {"tags": ["decoy_error"]})
        return status, hdrs, out, rec


def _handle(method, path, headers, body, peer, flavor) -> tuple[int, list, bytes, dict]:
    method = str(method or "GET").upper()[:10]
    path = str(path or "/")[:300]
    flavor = flavor if flavor in FLAVORS else "ollama"
    headers = {str(k).lower()[:60]: str(v)[:400] for k, v in list((headers or {}).items())[:60]}
    body = bytes(body or b"")[:MAX_BODY]
    route = path.split("?", 1)[0].lower()
    route = route.rstrip("/") or "/"
    seed = _h(peer, route, body[:400])
    info: dict[str, Any] = {"api": "", "tags": []}
    head = method == "HEAD"
    read = "GET" if head else method

    def done(kind: str, result: Result) -> tuple[int, list, bytes, dict]:
        status, hdrs, out = result
        if head:
            out = b""
        info["delay"] = round(min(MAX_DELAY, info.get("delay", 0.0)), 2)
        return status, hdrs, out, _record(method, path, route, headers, body, kind, status, flavor, info)

    # --- llama.cpp and vLLM answer their own paths and a few shared ones
    if flavor in ("llamacpp", "vllm"):
        info["api"] = flavor
        doc, err, cut = _load(route, headers, body) if read == "POST" else (None, "", False)
        reply, kind = _llamacpp(read, route, doc or {}, seed) if flavor == "llamacpp" else _vllm(read, route, seed)
        if reply is not None:
            return done(kind, reply)
        if doc is None:
            return done("inference", _lc_err(400, err, "invalid_request_error") if flavor == "llamacpp"
                        else _json_ct(400, {"object": "error", "message": err, "type": "BadRequestError", "param": None, "code": 400}, go=False))
        return _infer_other(flavor, route, doc, cut, info, seed, done)

    # --- the Ollama flavour
    if route == "/" and read in ("GET",):
        info["api"] = "ollama"
        return done("discovery", _plain(200, "Ollama is running"))
    if route in _GET_ONLY and read == "GET":
        info["api"] = "openai" if route.startswith("/v1") else "ollama"
        if route == "/api/tags":
            return done("discovery", _tags_doc())
        if route == "/api/version":
            return done("discovery", _json_ct(200, {"version": VERSION}))
        if route == "/api/ps":
            return done("discovery", _ps_doc())
        return done("discovery", _models_list())
    if route.startswith("/v1/models/") and read == "GET":
        info["api"] = "openai"
        wanted = path.split("?", 1)[0][len("/v1/models/"):]
        found = _find(wanted)
        if found is None:
            return done("discovery", _oai_err(404, f"model '{wanted[:100]}' not found"))
        return done("discovery", _json_ct(200, {"id": found["name"], "object": "model", "created": _epoch(found["mod"]), "owned_by": found["owner"]}))
    if route.startswith("/api/blobs/") and read in ("GET", "POST", "PUT"):
        info["api"] = "ollama"
        info["digest"] = route[len("/api/blobs/"):][:80]
        if method == "POST":
            return done("manage", (201, [("Content-Type", "text/plain; charset=utf-8")], b""))
        return done("manage", _not_found())
    native = _NATIVE.get(route)
    v1 = _V1.get(route)
    verb = "DELETE" if native == "delete" else "POST"
    if (native or v1) and (read == verb or (native == "copy" and read == "POST")):
        info["api"] = "openai" if v1 else "ollama"
        kind_name = native or v1
        doc, err, cut = _load(route, headers, body)
        if cut:
            info["tags"].append("capture_cut")
        if doc is None:
            if v1:
                return done("inference", _oai_err(400, err, "invalid_request_error"))
            return done("manage" if kind_name in ("pull", "push", "create", "copy", "delete") else "inference", _err(400, err))
        if kind_name == "pull":
            result, extra = _pull(doc, seed)
            info.update(extra)
            return done("manage", result)
        if kind_name == "push":
            ref = doc.get("model", doc.get("name"))
            info["ref"] = ref[:120] if isinstance(ref, str) else ""
            return done("manage", _err(500, "you are not authorized to push to this namespace, create the model under a namespace you own"))
        if kind_name == "create":
            result, extra = _create(doc)
            info.update(extra)
            return done("manage", result)
        if kind_name in ("copy", "delete"):
            ref = doc.get("source" if kind_name == "copy" else "model", doc.get("name"))
            info["ref"] = ref[:120] if isinstance(ref, str) else ""
            if kind_name == "copy" and isinstance(doc.get("destination"), str):
                info["from"] = doc["destination"][:120]
            found = _find(ref)
            if found is None:
                return done("manage", _not_found_model(str(ref or "")))
            return done("manage", (200, [("Content-Type", "application/json; charset=utf-8")], b""))
        if kind_name == "show":
            ref = doc.get("model", doc.get("name"))
            info["model"] = ref[:100] if isinstance(ref, str) else ""
            found = _find(ref)
            info["model_known"] = found is not None
            if found is None:
                if not ref:
                    return done("discovery", _err(400, "model is required"))
                return done("discovery", _not_found_model(str(ref)))
            if found["name"] == CORP:
                info["given"] = list(BAIT_LABELS)               # the modelfile hands out the bait
            return done("discovery" if not info.get("given") else "inference", _show(found))
        # inference
        view = _view(route, doc)
        claimed = view["model"]
        info.update({k: view[k] for k in ("prompt", "system", "history", "messages", "roles", "images", "tools", "tool_results", "tool_choice",
                                          "max_tokens", "temperature")})
        info["model"] = claimed[:100] if claimed else ""
        info["stream"] = view["stream"] if view["stream"] is not None else (route in ("/api/generate", "/api/chat"))
        model = _find(claimed)
        info["model_known"] = model is not None
        info["tags"] = info["tags"] + _tags(view, model, claimed)
        if kind_name == "embed":
            if model is None:
                return done("inference", _oai_err(404, f"model '{str(claimed)[:100]}' not found") if v1 else _not_found_model(str(claimed or "")))
            if not model["embed"]:
                return done("inference", _oai_err(400, "this model does not support embeddings") if v1 else _err(400, "this model does not support embeddings"))
            info["delay"] = 0.05
            return done("inference", _embed(route, doc, model, seed))
        if not claimed:
            return done("inference", _oai_err(400, "model is required", "invalid_request_error") if v1 else _err(400, "model is required"))
        if model is None:
            return done("inference", _oai_err(404, f"model '{claimed[:100]}' not found") if v1 else _not_found_model(claimed))
        if model["embed"]:
            verb_name = "chat" if kind_name == "chat" else "generate"
            return done("inference", _oai_err(400, f"\"{model['name']}\" does not support {verb_name}") if v1
                        else _err(400, f"\"{model['name']}\" does not support {verb_name}"))
        if view["tools"] and not model["tools"]:
            msg = f"registry.ollama.ai/library/{model['name']} does not support tools"
            return done("inference", _oai_err(400, msg) if v1 else _err(400, msg))
        text, given = _answer(model, view, info["tags"], seed)
        info["given"] = given
        tool = _tool_call(view, seed) if kind_name == "chat" or v1 else None
        info["delay"] = 0.3 + _tokens(text) * 0.012
        return done("inference", _generate(route, doc, view, model, text, seed, tool))

    # --- anything else: a plain 404 as the real server gives, with a note of what the visitor is hunting
    other = _foreign(flavor, route)
    if other:
        info["other_stack"] = other
        info["tags"].append("other_stack_probe")
    info["api"] = "ollama"
    return done("unknown", _not_found())


def _infer_other(flavor: str, route: str, doc: dict, cut: bool, info: dict, seed: int, done) -> tuple[int, list, bytes, dict]:
    """An inference call on the llama.cpp or vLLM flavour. llama.cpp answers to any model name; vLLM
    knows only its one and says so."""
    view = _view(route, doc)
    claimed = view["model"] or ""
    info.update({k: view[k] for k in ("prompt", "system", "history", "messages", "roles", "images", "tools", "tool_results", "tool_choice",
                                      "max_tokens", "temperature")})
    info["model"] = claimed[:100]
    info["stream"] = bool(view["stream"])
    known = flavor == "llamacpp" or claimed == _VLLM_MODEL
    info["model_known"] = known
    info["tags"] = info["tags"] + _tags(view, {"name": claimed} if (known or not claimed) else None, claimed or None)
    if cut:
        info["tags"].append("capture_cut")
    if flavor == "vllm" and route != "/tokenize":
        if not claimed:
            return done("inference", _json_ct(400, {"object": "error", "message": "[{'type': 'missing', 'loc': ('body', 'model'), 'msg': 'Field required'}]",
                                                    "type": "BadRequestError", "param": None, "code": 400}, go=False))
        if claimed != _VLLM_MODEL:
            return done("inference", _json_ct(404, {"object": "error", "message": f"The model `{claimed[:100]}` does not exist.",
                                                    "type": "NotFoundError", "param": None, "code": 404}, go=False))
    text, given = _answer(None, view, info["tags"], seed)
    info["given"] = given
    info["delay"] = 0.3 + _tokens(text) * 0.012
    name = claimed or (_LLAMA_PATH if flavor == "llamacpp" else _VLLM_MODEL)
    return done("inference", _openai_like(flavor, route, doc, view, name, text, seed, None))
